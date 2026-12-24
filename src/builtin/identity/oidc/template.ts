import { isUtf8 } from "node:buffer";
import type { TemplateIdentity } from "../../../core/policy.ts";
import { readDuration } from "../../../util/duration.ts";
import { badRequest } from "../../../util/errors.ts";
import { isObject } from "../../../util/json.ts";
import { jsonProblem } from "../../../util/json-problem.ts";
import { quote } from "../../../util/quote.ts";

/** Claims the server fills in itself. */
export const RESERVED_CLAIMS = ["iat", "aud", "exp", "iss", "sub", "namespace", "nonce", "auth_time", "at_hash", "c_hash"];

const NOTHING_FOUND = "no value could be found for one of the template directives";
/** Stands for any identity while a template is only checked. */
const NOBODY: TemplateIdentity = { entity: { id: "", name: "", metadata: null, aliases: [] }, groups: [] };

/** Values of a directive are JSON, so the text around them has no quotes. */
function resolve(directive: string, identity: TemplateIdentity, now: number): unknown {
  const parts = directive.split(".");
  const entity = identity.entity ?? NOBODY.entity!;
  if (parts[0] === "time") return resolveTime(parts.slice(1), now);
  if (parts[0] !== "identity") throw new Error(NOTHING_FOUND);
  if (parts[1] === "groups") throw new Error("string contains groups template directives but no groups were provided");
  if (parts[1] !== "entity") throw new Error(NOTHING_FOUND);
  const field = parts.slice(2);
  const labels = (values: Readonly<Record<string, string>> | null | undefined, path: string[]): unknown => (path.length === 0 ? (values ?? {}) : (values && Object.hasOwn(values, path.join(".")) ? values[path.join(".")] : ""));
  switch (field[0]) {
    case "id": if (field.length === 1) return entity.id; break;
    case "name": if (field.length === 1) return entity.name; break;
    case "metadata": return labels(entity.metadata, field.slice(1));
    case "groups":
      if (field.length === 2 && field[1] === "ids") return identity.groups.map((group) => group.id);
      if (field.length === 2 && field[1] === "names") return identity.groups.map((group) => group.name);
      break;
    case "aliases": {
      if (field.length < 3) throw new Error("invalid alias selector");
      const alias = entity.aliases.find((a) => a.mountAccessor === field[1]);
      if (field.length === 3 && (field[2] === "id" || field[2] === "name")) return alias?.[field[2]] ?? "";
      if (field[2] === "metadata") return labels(alias?.metadata, field.slice(3));
      if (field[2] === "custom_metadata") return labels(alias?.customMetadata, field.slice(3));
    }
  }
  throw new Error(NOTHING_FOUND);
}

function resolveTime(parts: string[], now: number): number {
  if (parts[0] !== "now") throw new Error(`invalid time selector ${quote(parts[0] ?? "")}`);
  if (parts.length === 1) return now;
  if (parts[1] !== "plus" && parts[1] !== "minus") throw new Error(`invalid time operator ${quote(parts[1] ?? "")}`);
  if (parts.length === 2) throw new Error("missing time operand");
  const text = parts.slice(2).join(".");
  const ns = readDuration(text);
  if (typeof ns === "string") throw new Error(`invalid duration: ${ns}`);
  const seconds = Number(ns / 1_000_000_000n);
  return parts[1] === "plus" ? now + seconds : now - seconds;
}

function render(template: string, identity: TemplateIdentity): string {
  const now = Math.floor(Date.now() / 1000);
  let out = "";
  template.split("{{").forEach((piece, i) => {
    const halves = piece.split("}}");
    if (halves.length !== (i === 0 ? 1 : 2)) throw new Error("unbalanced templating characters");
    out += i === 0 ? piece : JSON.stringify(resolve(halves[0]!.trim(), identity, now)) + halves[1]!;
  });
  return out;
}

/** The claims a template makes for an identity. */
export function claimsOf(template: string, identity: TemplateIdentity = NOBODY): Record<string, unknown> {
  if (template === "") return {};
  const claims: unknown = JSON.parse(render(template, identity));
  return isObject(claims) ? claims : {};
}

/** Takes a template as it was sent, plain or in base64, and returns the plain text once it proved to be usable. */
export function readTemplate(sent: string): string {
  if (sent === "") return "";
  const bytes = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(sent) ? Buffer.from(sent, "base64") : Buffer.from(sent);
  const readable = isUtf8(bytes);
  const plain = bytes.toString(readable ? "utf8" : "latin1");
  let text: string;
  try {
    text = render(plain, NOBODY);
  } catch (error) {
    throw badRequest(`error parsing template: ${(error as Error).message}`);
  }
  const problem = jsonProblem(text, !readable);
  if (problem) throw badRequest(`error parsing template JSON: ${problem}`);
  const claims: unknown = JSON.parse(text);
  // "null" is no object either, and has no claims to speak of.
  if (claims !== null && !isObject(claims)) throw badRequest(`error parsing template JSON: json: cannot unmarshal ${Array.isArray(claims) ? "array" : typeof claims === "boolean" ? "bool" : typeof claims} into Go value of type map[string]interface {}`);
  const taken = RESERVED_CLAIMS.find((name) => Object.hasOwn(claims ?? {}, name));
  if (taken) throw badRequest(`top level key ${quote(taken)} not allowed. Restricted keys: ${RESERVED_CLAIMS.join(", ")}`);
  return plain;
}
