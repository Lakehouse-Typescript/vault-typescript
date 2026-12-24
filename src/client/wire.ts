import { VaultError, invalidArgument } from "./errors.ts";

/** Fields whose content belongs to the user. Their keys stay as they are, in both directions. */
const OPAQUE = new Set([
  "metadata", "custom_metadata", "alias_metadata", "meta", "data", "options", "bound_claims", "claim_mappings", "provider_config", "default_extensions", "default_critical_options",
  "extensions", "critical_options", "allowed_user_key_lengths", "mapping", "merged_from_canonical_ids", "headers", "counts", "root_credentials_config",
]);

const camelNames = new Map<string, string>();
const snakeNames = new Map<string, string>();

function cached(names: Map<string, string>, name: string, make: (name: string) => string): string {
  const known = names.get(name);
  if (known !== undefined) return known;
  const made = make(name);
  // Unknown fields come from outside, so the memory for them has an end.
  if (names.size < 5000) names.set(name, made);
  return made;
}

/** `lease_duration` as `leaseDuration`. */
export function camelName(name: string): string {
  return cached(camelNames, name, (text) => text.replace(/[_-]([a-z0-9])/g, (_, next: string) => next.toUpperCase()));
}

/** `leaseDuration` as `lease_duration`. */
export function snakeName(name: string): string {
  return cached(snakeNames, name, (text) => text.replace(/[A-Z]/g, (letter) => `_${letter.toLowerCase()}`));
}

/** True for objects that are only data. */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function set(target: Record<string, unknown>, name: string, value: unknown): void {
  // A field with the name __proto__ stays a plain field.
  if (name === "__proto__") Object.defineProperty(target, name, { value, enumerable: true, configurable: true, writable: true });
  else target[name] = value;
}

function rename(value: unknown, name: (field: string) => string): unknown {
  if (Array.isArray(value)) return value.map((item) => rename(item, name));
  if (!isPlainObject(value)) return value;
  const renamed: Record<string, unknown> = {};
  for (const [field, item] of Object.entries(value)) {
    if (item !== undefined) set(renamed, name(field), OPAQUE.has(snakeName(field)) ? item : rename(item, name));
  }
  return renamed;
}

/** Fields of the server as this client names them: `lease_duration` becomes `leaseDuration`. */
export function fromWire<T>(value: unknown): T {
  return rename(value, camelName) as T;
}

/** Fields of this client as the server names them. Fields without a value are left out. */
export function toWire(value: object): Record<string, unknown> {
  return rename(value, snakeName) as Record<string, unknown>;
}

/** `fromWire` for a map whose keys are names of the user, such as mount paths. */
export function mapFromWire<T>(value: unknown): Record<string, T> {
  const map: Record<string, T> = {};
  if (isPlainObject(value)) for (const [name, item] of Object.entries(value)) set(map, name, fromWire(item));
  return map;
}

// ---- JSON -------------------------------------------------------------------------------------------------------

const rawJson = (JSON as { rawJSON?: (text: string) => unknown }).rawJSON;

/** Whole numbers beyond 2^53 go out exactly when they come as `bigint`. */
export function stringify(value: unknown): string {
  return JSON.stringify(value, (_, item: unknown) => {
    if (typeof item !== "bigint") return item;
    if (rawJson) return rawJson(item.toString());
    if (item >= BigInt(Number.MIN_SAFE_INTEGER) && item <= BigInt(Number.MAX_SAFE_INTEGER)) return Number(item);
    throw invalidArgument("This runtime sends whole numbers up to 2^53 only. Send larger ones as text.");
  });
}

/** Parses JSON. With `bigints`, whole numbers beyond 2^53 come as `bigint` instead of losing digits. */
export function parse(text: string, bigints: boolean): unknown {
  if (!bigints) return JSON.parse(text);
  return JSON.parse(text, function (_, item: unknown, context?: { source?: string }) {
    if (typeof item !== "number" || Number.isSafeInteger(item)) return item;
    const source = context?.source;
    return source !== undefined && /^-?\d+$/.test(source) ? BigInt(source) : item;
  } as (key: string, value: unknown) => unknown);
}

/** True when this runtime can read large numbers exactly. */
export function supportsBigints(): boolean {
  return typeof parse("9007199254740993", true) === "bigint";
}

// ---- Paths and headers ------------------------------------------------------------------------------------------

/** Makes a path safe for a URL. Slashes stay, and dots that would climb up are refused. */
export function encodePath(path: string): string {
  return path.split("/").map((part) => {
    // URLs drop these parts, so the call would reach another path than the one you wrote.
    if (part === "." || part === "..") throw invalidArgument(`The path "${path}" holds "${part}", which a URL cannot carry.`);
    try {
      return encodeURIComponent(part);
    } catch (cause) {
      throw new VaultError("INVALID_ARGUMENT", "The path holds half a character.", { cause });
    }
  }).join("/");
}

/** Returns the name of a role, key or user when it can be one part of a path. */
export function checkName(name: string): string {
  if (typeof name !== "string" || name === "") throw invalidArgument("A name is needed here, and it is empty.");
  if (name.includes("/")) throw invalidArgument(`The name "${name}" holds a slash.`);
  return name;
}

/** A mount path without slashes at its ends. */
export function cleanMount(mount: string): string {
  const clean = mount.replace(/^\/+|\/+$/g, "");
  if (clean === "") throw invalidArgument("The mount path is empty.");
  return clean;
}

/** Refuses values that a header cannot carry, without showing them. */
export function headerValue(value: string, what: string): string {
  if (!/^[\x21-\x7e](?:[\x20-\x7e\t]*[\x21-\x7e])?$/.test(value)) throw invalidArgument(`The ${what} holds characters that a header cannot carry, such as a line break.`);
  return value;
}
