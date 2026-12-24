// Sends the same requests to two servers and reports where the answers differ.
// Usage: node test/compat/compare.ts <reference-url> <our-url> <file...>
// Lines: METHOD path [json] | TOKEN x | NS x | HDR name [value] | SAVE v | WAIT ms | DIFF reason (the next answer may differ) | ANYORDER (lists of the next answer may be in any order) | BASE64 v text | CODE v otpauth-url (both save a computed value) | LET v json | X509 (from here on take certificates apart and show content types) | OPENBAO (the reference is OpenBao: leaves out what only Vault has) | # comment
// $v.a.b or ${v.a.b} in a line stands for a value saved from the last answer of the same server.
import { readFileSync } from "node:fs";
import { hotpCode, totpCounter, type TotpAlgorithm } from "../../src/crypto/totp.ts";
import { describe, describeDer } from "./pki-describe.ts";
import { describeSshDb } from "./ssh-db-describe.ts";
import { describeTransit } from "./transit-describe.ts";

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

interface Side { readonly url: string; token: string; namespace: string; headers: Record<string, string>; saved: Record<string, Json>; last: Json }
export interface Answer { status: number; body: Json }

const LOOSE_NUMBER = /^(?:ttl|creation_time|server_time_utc|lease_duration|expiration|last_renewal_time|exp|iat|nbf|revocation_time|not_before|not_after|encryptions|num_.*|creation_ttl|serial_number)$/;
const HIDDEN = /^(?:request_id|version|build_date|cluster_name|cluster_id|running_plugin_version|running_sha256|plugin_version|storage_prefix|hostname|api_address|cluster_address)$/;

/** Set by the line X509. */
let certificates = false;
/** Set by the line OPENBAO. */
let openbao = false;

/** Fields that only one of Vault and OpenBao has. */
const ONE_SIDED = new Set(["mount_type", "chroot_namespace", "allowed_response_headers", "allow_slashes_in_identity_templates", "allow_wildcards_in_identity_templates", "cas_required", "modified", "version", "scim_client_id", "metadata_cas_required", "current_metadata_version", "soft_deleted"]);

const TIME = /\b\d{4}-\d\d-\d\d[T ]\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d| \+0000 UTC)/g;
/** Milliseconds between the same time on both servers that pass for equal. */
const TIME_SLACK = 5000;

const RULES: [RegExp, string][] = [
  // What is left of a time that started a few seconds ago.
  [/(?<=max_ttl of \\?")(?:\d+h)?(?:\d+m)?5\ds(?=\\?")/g, "<almost full>"],
  // Left over from the formatting of an error that is not there.
  [/: %!w\(<nil>\)/g, ""],
  [/\b[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}\b/g, "<uuid>"],
  [/\bhv[sbr]\.[\w-]+(?:\.[A-Za-z0-9]{5,6})?/g, "<token>"],
  [/(?<=<uuid>)\.[A-Za-z\d]{5,6}\b/g, ".<namespace>"],
  [TIME, "<time>"],
  [/\bvault-eab-0-[\w-]{43}/g, "<eab key>"],
  [/\b(?:[\da-f]{2}:){17,19}[\da-f]{2}\b/g, "<serial>"],
  [/\b((?:auth_)?[a-z][a-z-]*)_[\da-f]{8}\b/g, "$1_<id>"],
  [/\bh[\da-f]{64}\b|\b[\da-f]{40}\b/g, "<hash>"],
  [/\b(vault:v\d+:)[A-Za-z0-9+/]{20,}={0,2}/g, "$1<data>"],
  [/\b\d+h\d+m\d+\.\d+s\b/g, "<duration>"],
  [/https?:\/\/127\.0\.0\.1:\d+/g, "<server>"],
  [/\bsecret=[A-Z2-7]+/g, "secret=<secret>"],
  [/\bhvo_secret_\w{64}\b/g, "<client secret>"],
  [/\b(?=[a-z\d]*[A-Z])(?=[A-Z\d]*[a-z])(?:[A-Za-z\d]{32}|[A-Za-z\d]{26})\b/g, "<random id>"],
];

function hide(text: string): string {
  if (text.startsWith("iVBORw0KGgo")) return `<png ${Buffer.from(text.slice(0, 40), "base64").readUInt32BE(16)}>`;
  let out = text;
  for (const [from, to] of RULES) out = out.replace(from, to);
  return /^[A-Za-z0-9]{24}$/.test(out) ? "<random>" : out;
}

/** What a signed token says, without the parts that differ on every server. */
function describeJwt(text: string): string | undefined {
  if (!/^eyJ[\w-]+\.eyJ[\w-]+\.[\w-]+$/.test(text)) return undefined;
  const [header, payload] = text.split(".").slice(0, 2).map((part) => JSON.parse(Buffer.from(part, "base64url").toString()) as { [key: string]: Json });
  for (const name of ["at_hash", "c_hash", "auth_time"]) if (payload && name in payload) payload[name] = `<${name}>`;
  return `<jwt ${JSON.stringify(normalize(header!))} ${JSON.stringify(normalize(payload!))}>`;
}

/** The code an authenticator app shows for an otpauth address now, or in the period after when `next` is set. */
function appCode(address: string, next: number): string {
  const q = new URL(address).searchParams;
  const key = { secret: q.get("secret") ?? "", algorithm: (q.get("algorithm") ?? "SHA1") as TotpAlgorithm, digits: Number(q.get("digits") ?? 6), period: Number(q.get("period") ?? 30), skew: 0 };
  return hotpCode(key, totpCounter(key) + next);
}

export function normalize(value: Json, key = ""): Json {
  if (HIDDEN.test(key) && typeof value === "string" && value !== "") return `<${key}>`;
  if (openbao && typeof value === "string") {
    if (/^(?:id|namespace_id)$/.test(key) && /^[A-Za-z\d]{5,6}$/.test(value)) return "<namespace>";
    // The own words of Vault for a refusal stay.
    value = value.replace(/^\d errors? occurred:\n\t\* permission denied\n(?:\t\* invalid token\n)?\n$/, "permission denied").replace(/\bhv[sbr]\.[\w-]+(?:\.[A-Za-z\d]{5,6})?/g, "<token>").replace(/\b(?:s\.[A-Za-z\d]{24}|[br]\.[\w-]{24,})(?:\.[A-Za-z\d]{5,6})?(?![\w.])/g, "<token>").replace(/\b(?=[a-z\d]*[A-Z])(?=[A-Z\d]*[a-z])[A-Za-z\d]{24}(?:\.[A-Za-z\d]{5,6})?(?![\w.])/g, "<accessor>");
  }
  if (typeof value === "string") return describeJwt(value) ?? (certificates ? (describe(value) as Json | undefined) : undefined) ?? describeSshDb(key, value) ?? describeTransit(key, value) ?? hide(value);
  if (typeof value === "number") return (LOOSE_NUMBER.test(key) || (/^\d+$/.test(key) && value > 1e9)) && Math.abs(value) > 5 ? `~${Math.abs(value) > 1e9 ? "now" : Math.round(value / 60)}` : value;
  // Vault's registry of AI agents is not part of this server, and neither is the policy that comes with it.
  if (key === "warnings" && Array.isArray(value) && value.length === 0) return null;
  if (Array.isArray(value)) return value.filter((v) => v !== "default-ceiling").map((v) => normalize(v));
  if (value && typeof value === "object") {
    const out: Record<string, Json> = {};
    const more: Record<string, Json[]> = {};
    for (const k of Object.keys(value).sort()) {
      if (k === "agent-registry/" || (openbao && ONE_SIDED.has(k))) continue;
      // Ids become the same word, so their values are kept side by side.
      const name = hide(k);
      const next = "kty" in value && /^[nxy]$/.test(k) ? "<number>" : normalize(value[k]!, k);
      if (name !== k && name in out) (more[name] ??= [out[name]!]).push(next);
      else out[name] = next;
    }
    for (const [name, values] of Object.entries(more)) out[name] = sortLists(values);
    return out;
  }
  return value;
}

/** Puts every list in the order of its content, for answers that come in the order of random ids. */
export function sortLists(value: Json): Json {
  if (Array.isArray(value)) return value.map(sortLists).sort((a, b) => (JSON.stringify(a) < JSON.stringify(b) ? -1 : 1));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, sortLists(v)]));
  return value;
}

/** Paths where two values differ. */
export function differences(a: Json, b: Json, path = ""): string[] {
  if (JSON.stringify(a) === JSON.stringify(b)) return [];
  if (a && b && typeof a === "object" && typeof b === "object" && !Array.isArray(a) && !Array.isArray(b)) {
    return [...new Set([...Object.keys(a), ...Object.keys(b)])].flatMap((key) => {
      if (!(key in a)) return [`${path}.${key}: only ours: ${JSON.stringify(b[key]).slice(0, 300)}`];
      if (!(key in b)) return [`${path}.${key}: missing in ours, reference has ${JSON.stringify(a[key]).slice(0, 300)}`];
      return differences(a[key]!, b[key]!, `${path}.${key}`);
    });
  }
  if (Array.isArray(a) && Array.isArray(b) && a.length === b.length && JSON.stringify([a, b]).length > 400) return a.flatMap((one, i) => differences(one, b[i]!, `${path}[${i}]`));
  const [left, right] = [JSON.stringify(a) ?? "", JSON.stringify(b) ?? ""];
  // Long values are shown from shortly before the place where they part.
  let start = 0;
  if (left.length > 400) while (left[start] === right[start]) start++;
  const shown = (text: string): string => (start > 60 ? `…${text.slice(start - 40, start + 160)}` : text.slice(0, 400));
  return [`${path || "."}: reference ${shown(left)}\n${" ".repeat(path.length || 1)}  ours      ${shown(right)}`];
}

/** Times that lie further apart than the two requests did. `normalize` makes all times look the same, so this looks at the plain answers. */
export function lateTimes(a: Json, b: Json, path = ""): string[] {
  if (typeof a === "string" && typeof b === "string") {
    if (HIDDEN.test(path.slice(path.lastIndexOf(".") + 1))) return [];
    const [left, right] = [a.match(TIME) ?? [], b.match(TIME) ?? []];
    const at = (text: string): number => Date.parse(text.replace(" +0000 UTC", "Z").replace(/(\.\d{3})\d+/, "$1"));
    const wrong = left.length === right.length && left.some((text, i) => Math.abs(at(text) - at(right[i]!)) > TIME_SLACK);
    return wrong ? [`${path}: reference ${a.slice(0, 200)}, ours ${b.slice(0, 200)}`] : [];
  }
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return [];
  const others = new Map(Object.entries(b).map(([key, value]) => [hide(key), value]));
  return Object.entries(a).flatMap(([key, value]) => (others.has(hide(key)) ? lateTimes(value as Json, others.get(hide(key))!, `${path}.${hide(key)}`) : []));
}

function fill(line: string, saved: Record<string, Json>, escape = false): string {
  return line.replace(/\$\{(\w+)((?:\.[\w<>/-]+)*)\}|\$(\w+)((?:\.[\w<>/-]+)*)/g, (whole, inner: string | undefined, innerRest: string, outer: string, outerRest: string) => {
    const [name, rest] = inner === undefined ? [outer, outerRest] : [inner, innerRest];
    if (!(name in saved)) return whole;
    let value: Json | undefined = saved[name];
    let more = "";
    for (const part of rest.split(".").slice(1)) {
      const from: Json | undefined = value;
      const get = (name: string): Json | undefined => (from && typeof from === "object" ? (Array.isArray(from) ? from[Number(name)] : from[name]) : undefined);
      value = get(part);
      // In a path the name may be followed by more of the path.
      const slash = part.indexOf("/");
      if (value === undefined && slash > 0) [value, more] = [get(part.slice(0, slash)), part.slice(slash)];
    }
    return (typeof value === "string" ? (escape ? JSON.stringify(value).slice(1, -1) : value) : JSON.stringify(value ?? null)) + more;
  });
}

async function send(side: Side, method: string, path: string, body: string): Promise<Answer> {
  const headers: Record<string, string> = { ...side.headers };
  if (side.token) headers["X-Vault-Token"] = side.token;
  if (side.namespace) headers["X-Vault-Namespace"] = side.namespace;
  if (method === "PATCH") headers["Content-Type"] ??= "application/merge-patch+json";
  const response = await fetch(`${side.url}/v1/${path}`, { method, headers, body: body || null, redirect: "manual" });
  const bytes = Buffer.from(await response.arrayBuffer());
  const text = bytes.toString();
  let parsed: Json = text;
  try {
    parsed = text === "" ? null : (JSON.parse(text) as Json);
  } catch {
    if (certificates && !Buffer.from(text).equals(bytes)) parsed = describeDer(bytes) as Json;
  }
  if (certificates && response.headers.get("content-type") !== "application/json") parsed = { type: response.headers.get("content-type"), body: parsed };
  return { status: response.status, body: parsed };
}

export async function compareLines(lines: string[], reference: string, ours: string, report: (text: string) => void, verbose = false): Promise<{ requests: number; different: number }> {
  const make = (url: string): Side => ({ url, token: "root", namespace: "", headers: {}, saved: {}, last: null });
  const sides = [make(reference), make(ours)] as const;
  let expected = "";
  let anyOrder = false;
  certificates = false;
  openbao = false;
  let requests = 0;
  let different = 0;
  for (const raw of lines) {
    const line = raw.trim();
    if (line === "" || line.startsWith("#")) continue;
    const [word = "", ...others] = line.split(" ");
    const rest = others.join(" ");
    if (word === "DIFF") { expected = rest || "known"; continue; }
    if (word === "ANYORDER") { anyOrder = true; continue; }
    if (word === "OPENBAO") { openbao = true; continue; }
    if (word === "X509") { certificates = true; continue; }
    if (word === "LET") { for (const s of sides) s.saved[others[0]!] = JSON.parse(others.slice(1).join(" ")) as Json; continue; }
    if (word === "WAIT") { await new Promise((resolve) => setTimeout(resolve, Number(rest))); continue; }
    if (word === "TOKEN") { for (const s of sides) s.token = rest === "none" || rest === "-" ? "" : fill(rest, s.saved); continue; }
    if (word === "NS") { for (const s of sides) s.namespace = rest; continue; }
    if (word === "HDR") { for (const s of sides) { const [name, ...value] = rest.split(" "); if (value.length) s.headers[name!] = fill(value.join(" "), s.saved); else delete s.headers[name!]; } continue; }
    if (word === "SAVE") { for (const s of sides) s.saved[rest] = s.last; continue; }
    if (word === "BASE64" || word === "CODE" || word === "NEXTCODE") {
      const [name = "", ...text] = others;
      for (const s of sides) s.saved[name] = word === "BASE64" ? Buffer.from(fill(text.join(" "), s.saved)).toString("base64") : appCode(fill(text.join(" "), s.saved), word === "CODE" ? 0 : 1);
      continue;
    }
    const [path = "", ...bodyParts] = others;
    requests++;
    const answers = await Promise.all(sides.map((s) => send(s, word, fill(path, s.saved), fill(bodyParts.join(" "), s.saved, true)).catch((error: unknown) => ({ status: 0, body: String(error) }))));
    answers.forEach((a, i) => { sides[i]!.last = a.body; });
    const [a, b] = answers as [Answer, Answer];
    const tidy = (body: Json): Json => (anyOrder ? sortLists(normalize(body)) : normalize(body));
    const found = [...(a.status === b.status ? [] : [`status: reference ${a.status}, ours ${b.status}`]), ...differences(tidy(a.body), tidy(b.body)), ...(anyOrder ? [] : lateTimes(a.body, b.body))];
    anyOrder = false;
    if (found.length > 0 && expected === "") {
      different++;
      report(`> ${line}\n${found.map((f) => `    ${f}`).join("\n")}`);
    } else if (verbose) report(`ok ${line}`);
    expected = "";
  }
  return { requests, different };
}

if (import.meta.main) {
  const [reference, ours, ...files] = process.argv.slice(2);
  if (!reference || !ours || files.length === 0) throw new Error("usage: compare.ts <reference-url> <our-url> <file...>");
  let failed = false;
  for (const file of files) {
    const { requests, different } = await compareLines(readFileSync(file, "utf8").split("\n"), reference, ours, (text) => console.log(text));
    console.log(`${file}: ${requests} requests, ${different} different`);
    failed ||= different > 0;
  }
  process.exitCode = failed ? 1 : 0;
}
