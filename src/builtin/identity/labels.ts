import { badRequest, internalError, LogicalError, multiError } from "../../util/errors.ts";
import type { FieldData } from "../../logical/framework.ts";
import { cleanPolicies } from "../../core/tokens.ts";
import type { Labels } from "./store.ts";
import { quote } from "../../util/quote.ts";

const MAX_LABELS = 64;
const MAX_NAME = 128;
const MAX_VALUE = 512;

/** True when the caller sent the field at all. Null counts and empties it. */
export function wasSent(data: FieldData, name: string): boolean {
  return Object.hasOwn(data.raw, name);
}

/** Metadata of an entity or group, checked against the limits. */
export function readMetadata(data: FieldData, kind: "entity" | "group"): Labels | null {
  if (!data.has("metadata") || data.raw["metadata"] === null) return null;
  const labels = data.pairs("metadata");
  const refuse = (why: string): LogicalError => internalError(`invalid ${kind} metadata: ${why}`);
  const entries = Object.entries(labels);
  if (entries.length > MAX_LABELS) throw refuse(`metadata cannot contain more than ${MAX_LABELS} key/value pairs`);
  for (const [name, value] of entries) {
    const pair = (why: string): LogicalError => refuse(`failed to load metadata pair (${quote(name)}, ${quote(value)}): ${why}`);
    if (name === "") throw pair("key cannot be blank");
    if (!/^[\w=/+-]+$/.test(name)) throw pair("key contains invalid characters");
    if (Buffer.byteLength(name) > MAX_NAME) throw pair(`key is too long (limit: ${MAX_NAME} characters)`);
    if (Buffer.byteLength(value) > MAX_VALUE) throw pair(`value is too long (limit: ${MAX_VALUE} characters)`);
  }
  return labels;
}

/** Custom metadata of an alias. All problems are reported at once. */
export function readCustomMetadata(data: FieldData): Labels {
  const labels = data.pairs("custom_metadata");
  const problems: string[] = [];
  const entries = Object.entries(labels);
  if (entries.length > MAX_LABELS) throw internalError(`custom_metadata validation failed: payload must contain at most ${MAX_LABELS} keys, provided ${entries.length}`);
  for (const [name, value] of entries) {
    const [nameSize, valueSize] = [Buffer.byteLength(name), Buffer.byteLength(value)];
    if (nameSize === 0 || nameSize > MAX_NAME) problems.push(`length of key ${quote(name)} is ${nameSize} but must be 0 < len(key) <= ${MAX_NAME}`);
    if (valueSize === 0 || valueSize > MAX_VALUE) problems.push(`length of value for key ${quote(name)} is ${valueSize} but must be 0 < len(value) <= ${MAX_VALUE}`);
    if (/\p{Cc}/u.test(name)) problems.push(`key ${quote(name)} (${name}) contains unprintable characters`);
    if (/\p{Cc}/u.test(value)) problems.push(`value for key ${quote(name)} contains unprintable characters`);
  }
  if (problems.length > 0) throw new LogicalError(500, multiError(...problems.map((problem) => `custom_metadata validation failed: ${problem}`)));
  return labels;
}

/** Policy names of an entity or group. */
export function readPolicies(data: FieldData): string[] {
  const names = data.list("policies").map((name) => name.trim().toLowerCase());
  if (names.includes("root")) throw badRequest("policies cannot contain root");
  for (const name of names) {
    const refuse = (why: string): LogicalError => badRequest(`invalid policy name ${quote(name)}: policy name cannot ${why}`);
    if (name === "") throw refuse("be empty");
    const dots = name.split("/").find((part) => part === "." || part === "..");
    if (dots) throw refuse(`contain '${dots}' path segments`);
  }
  return cleanPolicies(names, false);
}
