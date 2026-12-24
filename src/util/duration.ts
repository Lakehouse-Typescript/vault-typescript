import { badRequest } from "./errors.ts";
import { isRawNumber } from "./json.ts";

const SECOND = 1_000_000_000n;
const DAY = 86_400n * SECOND;
/** Times are 64 bits of nanoseconds, a little more than 292 years. */
const MAX_NS = 2n ** 63n;
const UNIT_NS: Record<string, bigint> = { ns: 1n, us: 1_000n, "µs": 1_000n, "μs": 1_000n, ms: 1_000_000n, s: SECOND, m: 60n * SECOND, h: 3600n * SECOND };
const TOO_LARGE = "multiplication of durations resulted in overflow, one operand may be too large";

/** Reads "1h30m" or "2.5s" as nanoseconds, or says in a text what is wrong. */
export function readUnits(text: string): bigint | string {
  const invalid = `time: invalid duration ${quote(text)}`;
  const negative = text.startsWith("-");
  let rest = /^[+-]/.test(text) ? text.slice(1) : text;
  if (rest === "0") return 0n;
  if (rest === "") return invalid;
  let total = 0n;
  while (rest !== "") {
    const [number, whole = "", fraction = ""] = /^(\d*)(?:\.(\d*))?/.exec(rest)!;
    if (whole === "" && fraction === "") return invalid;
    if (BigInt(whole || "0") > MAX_NS) return invalid;
    const unit = /^[^\d.]*/.exec(rest.slice(number.length))![0];
    if (unit === "") return `time: missing unit in duration ${quote(text)}`;
    const scale = Object.hasOwn(UNIT_NS, unit) ? UNIT_NS[unit] : undefined;
    if (scale === undefined) return `time: unknown unit ${quote(unit)} in duration ${quote(text)}`;
    total += BigInt(whole || "0") * scale;
    if (fraction !== "") total += BigInt(Math.trunc(Number(`0.${fraction}`) * Number(scale)));
    if (total > MAX_NS) return invalid;
    rest = rest.slice(number.length + unit.length);
  }
  if (negative) return -total;
  return total === MAX_NS ? invalid : total;
}

/** Reads a time as clients send it: seconds as digits, whole days as "7d", or a text with units. Returns nanoseconds, or what is wrong. */
export function readDuration(text: string): bigint | string {
  if (text === "") return 0n;
  const days = text.endsWith("d");
  const digits = days ? text.slice(0, -1) : text;
  const number = /^[+-]?\d+$/.test(digits) ? BigInt(digits.replace("+", "")) : undefined;
  const fits = number !== undefined && number >= -MAX_NS && number < MAX_NS;
  if (days && !fits) return `strconv.ParseInt: parsing ${quote(digits)}: ${number === undefined ? "invalid syntax" : "value out of range"}`;
  if (!fits) return readUnits(text);
  const ns = number * (days ? DAY : SECOND);
  return ns >= MAX_NS || ns <= -MAX_NS ? TOO_LARGE : ns;
}

/** Whole seconds of a time as clients send it. Numbers may still be in the form they had in the request. */
export function parseTtl(value: unknown): number {
  if (value === undefined || value === null) return 0;
  const text = typeof value === "string" ? value : typeof value === "number" || typeof value === "bigint" ? String(value) : isRawNumber(value) ? value.rawJSON : undefined;
  if (text === undefined) throw badRequest("could not parse duration from input");
  const ns = readDuration(text);
  if (typeof ns === "string") throw badRequest(ns);
  return Number(ns / SECOND);
}

/** Puts a text in quotes. Control characters and letters outside of ASCII are shown byte by byte. */
function quote(text: string): string {
  return `"${[...Buffer.from(text)].map((b) => (b < 0x20 || b >= 0x80 ? `\\x${b.toString(16).padStart(2, "0")}` : (b === 0x22 || b === 0x5c ? "\\" : "") + String.fromCharCode(b))).join("")}"`;
}

/** Formats seconds like "768h0m0s". */
export function formatDuration(seconds: number): string {
  if (seconds === 0) return "0s";
  const sign = seconds < 0 ? "-" : "";
  let rest = Math.abs(seconds);
  const h = Math.floor(rest / 3600);
  rest -= h * 3600;
  const m = Math.floor(rest / 60);
  rest = Math.round((rest - m * 60) * 1e9) / 1e9;
  if (h > 0) return `${sign}${h}h${m}m${rest}s`;
  if (m > 0) return `${sign}${m}m${rest}s`;
  return `${sign}${rest}s`;
}

/** Formats nanoseconds like "1h30m0.5s", "1.5ms" or "2µs". */
export function formatNs(ns: bigint): string {
  const size = ns < 0n ? -ns : ns;
  const sign = ns < 0n ? "-" : "";
  const decimal = (scale: bigint): string => `${size / scale}.${(size % scale).toString().padStart(String(scale).length - 1, "0")}`.replace(/\.?0+$/, "");
  if (size !== 0n && size < SECOND) return `${sign}${size < 1_000n ? `${size}ns` : size < 1_000_000n ? `${decimal(1_000n)}µs` : `${decimal(1_000_000n)}ms`}`;
  const minutes = size / (60n * SECOND);
  const rest = size % (60n * SECOND);
  const seconds = `${rest / SECOND}${rest % SECOND === 0n ? "" : `.${(rest % SECOND).toString().padStart(9, "0").replace(/0+$/, "")}`}s`;
  return `${sign}${minutes >= 60n ? `${minutes / 60n}h` : ""}${minutes > 0n ? `${minutes % 60n}m` : ""}${seconds}`;
}

/** Formats seconds without the empty parts, like "768h" or "1h30m". */
export function formatDurationShort(seconds: number): string {
  return formatDuration(seconds).replace(/([hm])0s$/, "$1").replace(/h0m$/, "h");
}

let lastNs = 0n;

/** Current time in nanoseconds, strictly increasing within the process. */
export function nowNs(): bigint {
  let ns = BigInt(Date.now()) * 1_000_000n + (process.hrtime.bigint() % 1_000_000n);
  if (ns <= lastNs) ns = lastNs + 1n;
  lastNs = ns;
  return ns;
}

/** RFC 3339 in UTC with nanoseconds and without trailing zeros. */
export function formatTimeNs(ns: bigint): string {
  let seconds = ns / 1_000_000_000n;
  let fraction = ns % 1_000_000_000n;
  if (fraction < 0n) {
    fraction += 1_000_000_000n;
    seconds -= 1n;
  }
  const base = new Date(Number(seconds) * 1000).toISOString().slice(0, 19);
  const digits = fraction === 0n ? "" : `.${fraction.toString().padStart(9, "0").replace(/0+$/, "")}`;
  return `${base}${digits}Z`;
}

export function nowRfc3339(): string {
  return formatTimeNs(nowNs());
}

/** RFC 3339 with whole seconds. */
export function formatUnix(seconds: number): string {
  return `${new Date(Math.trunc(seconds) * 1000).toISOString().slice(0, 19)}Z`;
}

const LAYOUT = "2006-01-02T15:04:05Z07:00";
/** The parts of a date after RFC 3339: how each looks, its name in the layout and, for a number, its range. */
const DATE_PARTS: readonly [RegExp, string, string?, number?, number?][] = [
  [/^\d{4}/, "2006"], [/^-/, "-"], [/^\d\d/, "01", "month", 1, 12], [/^-/, "-"], [/^\d\d/, "02"], [/^T/, "T"], [/^\d\d?/, "15", "hour", 0, 23], [/^:/, ":"], [/^\d\d/, "04", "minute", 0, 59], [/^:/, ":"],
  [/^\d\d/, "05", "second", 0, 59], [/^(?:[.,]\d+)?/, ""], [/^(?:Z|[+-]\d\d:\d\d)/, "Z07:00"],
];

/** Reads a date like "2030-01-31T10:00:00Z" as nanoseconds since 1970, or says in a text what is wrong. */
export function readTime(text: string): bigint | string {
  const refuse = (why: string): string => `parsing time ${quote(text)}${why}`;
  const found: string[] = [];
  let rest = text;
  for (const [pattern, name, what, low = 0, high = 0] of DATE_PARTS) {
    const part = pattern.exec(rest)?.[0];
    if (part === undefined) return refuse(` as ${quote(LAYOUT)}: cannot parse ${quote(rest)} as ${quote(name)}`);
    if (what && (Number(part) < low || Number(part) > high)) return refuse(`: ${what} out of range`);
    found.push(part);
    rest = rest.slice(part.length);
  }
  const zone = found[12]!;
  const [zoneHours, zoneMinutes] = zone === "Z" ? [0, 0] : [Number(zone.slice(1, 3)), Number(zone.slice(4))];
  if (zoneHours > 24) return refuse(": time zone offset hour out of range");
  if (zoneMinutes > 60) return refuse(": time zone offset minute out of range");
  if (rest !== "") return refuse(`: extra text: ${quote(rest)}`);
  const date = new Date(0);
  date.setUTCFullYear(Number(found[0]), Number(found[2]) - 1, Number(found[4]));
  if (date.getUTCDate() !== Number(found[4])) return refuse(": day out of range");
  date.setUTCHours(Number(found[6]), Number(found[8]) - (zoneHours * 60 + zoneMinutes) * (zone.startsWith("-") ? -1 : 1), Number(found[10]));
  return BigInt(date.getTime()) * 1_000_000n + BigInt(found[11]!.slice(1, 10).padEnd(9, "0"));
}

export function parseTimeNs(text: string): bigint | undefined {
  const ns = readTime(text);
  return typeof ns === "string" ? undefined : ns;
}

/** Time value that means "never set". */
export const ZERO_TIME = "0001-01-01T00:00:00Z";

export function unixNow(): number {
  return Math.floor(Date.now() / 1000);
}
