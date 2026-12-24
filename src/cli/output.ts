import { isObject } from "../util/json.ts";
import type { Context } from "./command.ts";
import { Fail } from "./fail.ts";
import type { Fields, Secret } from "./http.ts";
import { headed } from "./table.ts";
import { Ordered, pick, quotedList, shortSeconds, sortedKeys, toJson, toText } from "./values.ts";

const AUTH_FIELDS = ["client_token", "accessor", "policies", "token_policies", "identity_policies", "metadata", "orphan", "entity_id", "lease_duration", "renewable", "mfa_requirement"];
const WRAP_FIELDS = ["token", "accessor", "ttl", "creation_time", "creation_path", "wrapped_accessor"];
const DEFAULTS: Fields = { request_id: "", lease_id: "", lease_duration: 0, renewable: false, client_token: "", accessor: "", orphan: false, entity_id: "", token: "", ttl: 0, creation_time: "0001-01-01T00:00:00Z", creation_path: "", wrapped_accessor: "" };

function mfaFields(requirement: unknown): unknown {
  if (!isObject(requirement)) return null;
  const constraints = (requirement["mfa_constraints"] ?? {}) as Record<string, { any?: Fields[] }>;
  const factors = (name: string): Ordered[] => (constraints[name]!.any ?? []).map((factor) => pick({ uses_passcode: false, ...factor }, ["type", "id", "uses_passcode", "name?"]));
  return new Ordered([["mfa_request_id", requirement["mfa_request_id"]], ["mfa_constraints", new Ordered(sortedKeys(constraints).map((name) => [name, new Ordered([["any", factors(name)]])]))]]);
}

/** An answer with its fields in the usual order. Whatever is missing gets its empty value. */
export function secretFields(secret: Secret): Ordered {
  const auth = secret.auth ? [["auth", pick({ ...DEFAULTS, ...secret.auth, mfa_requirement: mfaFields(secret.auth["mfa_requirement"]) }, AUTH_FIELDS)] as const] : [];
  const wrap = secret.wrap_info ? [["wrap_info", pick({ ...DEFAULTS, ...secret.wrap_info }, WRAP_FIELDS)] as const] : [];
  const mount = secret["mount_type"] ? [["mount_type", secret["mount_type"]] as const] : [];
  return new Ordered([...pick({ ...DEFAULTS, ...secret }, ["request_id", "lease_id", "lease_duration", "renewable", "data", "warnings"]).entries, ...auth, ...wrap, ...mount]);
}

/** Prints a value in a format other than table. */
export async function printStructured(context: Context, value: unknown): Promise<void> {
  if (context.format === "yaml") {
    const { toYaml } = await import("./yaml.ts");
    context.io.out(toYaml(value));
  } else if (context.format === "pretty") throw new Fail("Could not parse output: cannot use the pretty formatter for this type", 1);
  else context.print(toJson(value, true));
}

const LONG_LIVED = "∞";

/** A cell of a table. Numbers under names such as "ttl" or "lease_duration" are shown as durations. */
export function cell(name: string, value: unknown): string {
  if (typeof value === "number" && Number.isInteger(value) && /(?:ttl|duration|period)$/.test(name)) return shortSeconds(value);
  return toText(value);
}

function mfaRows(requirement: Fields): string[][] {
  const constraints = (requirement["mfa_constraints"] ?? {}) as Record<string, { any?: Fields[] }>;
  return [["mfa_request_id", toText(requirement["mfa_request_id"])], ...sortedKeys(constraints).flatMap((name) => (constraints[name]!.any ?? []).flatMap((factor) => {
    const prefix = `mfa_constraint_${name}_${toText(factor["type"])}`;
    return [[`${prefix}_id`, toText(factor["id"])], [`${prefix}_uses_passcode`, String(factor["uses_passcode"] === true)]];
  }))];
}

function authRows(auth: Fields): string[][] {
  if (isObject(auth["mfa_requirement"])) return mfaRows(auth["mfa_requirement"]);
  const metadata = isObject(auth["metadata"]) ? auth["metadata"] : {};
  const seconds = Number(auth["lease_duration"] ?? 0);
  return [
    ["token", toText(auth["client_token"] ?? "")], ["token_accessor", toText(auth["accessor"] ?? "")], ["token_duration", seconds > 0 ? shortSeconds(seconds) : LONG_LIVED], ["token_renewable", String(auth["renewable"] === true)],
    ["token_policies", quotedList(auth["token_policies"])], ["identity_policies", quotedList(auth["identity_policies"])], ["policies", quotedList(auth["policies"])],
    ...sortedKeys(metadata).map((key) => [`token_meta_${key}`, toText(metadata[key])]),
  ];
}

function wrapRows(wrap: Fields): string[][] {
  const time = String(wrap["creation_time"] ?? "").replace("T", " ").replace(/Z$/, " +0000 UTC");
  return [
    ["wrapping_token:", toText(wrap["token"] ?? "")], ["wrapping_accessor:", toText(wrap["accessor"] ?? "")], ["wrapping_token_ttl:", shortSeconds(Number(wrap["ttl"] ?? 0))], ["wrapping_token_creation_time:", time],
    ["wrapping_token_creation_path:", toText(wrap["creation_path"] ?? "")], ...(wrap["wrapped_accessor"] ? [["wrapped_accessor:", toText(wrap["wrapped_accessor"])]] : []),
  ];
}

export function secretRows(secret: Secret): string[][] {
  const rows: string[][] = [];
  const seconds = Number(secret["lease_duration"] ?? 0);
  if (secret["lease_id"]) rows.push(["lease_id", toText(secret["lease_id"])], ["lease_duration", seconds > 0 ? shortSeconds(seconds) : LONG_LIVED], ["lease_renewable", String(secret["renewable"] === true)]);
  else if (seconds > 0) rows.push(["refresh_interval", shortSeconds(seconds)]);
  if (secret.auth) rows.push(...authRows(secret.auth));
  if (secret.wrap_info) rows.push(...wrapRows(secret.wrap_info));
  return [...rows, ...dataRows(secret.data)];
}

export function dataRows(data: Fields | null | undefined): string[][] {
  return sortedKeys(data ?? {}).map((key) => [key, cell(key, data![key])]);
}

/** Prints an answer in the wanted format. In a table the warnings go to standard error. */
export async function printSecret(context: Context, secret: Secret): Promise<void> {
  if (context.format !== "table") return printStructured(context, secretFields(secret));
  const rows = secretRows(secret);
  if (rows.length > 0) context.print(headed(["Key", "Value"], rows));
  context.warnings(secret.warnings);
}

/** The value of a field as `-field` finds it. */
export function findField(secret: Secret, name: string): unknown {
  const { auth, wrap_info: wrap, data } = secret;
  const special: Record<string, () => unknown> = {
    ...(auth ? {
      token: () => auth["client_token"], token_accessor: () => auth["accessor"], token_duration: () => auth["lease_duration"], token_renewable: () => auth["renewable"], token_policies: () => auth["token_policies"] ?? [],
      identity_policies: () => auth["identity_policies"] ?? [], policies: () => auth["policies"] ?? [],
    } : {}),
    ...(wrap ? {
      wrapping_token: () => wrap["token"], wrapping_accessor: () => wrap["accessor"], wrapping_token_ttl: () => wrap["ttl"], wrapping_token_creation_time: () => wrap["creation_time"], wrapping_token_creation_path: () => wrap["creation_path"],
      wrapped_accessor: () => wrap["wrapped_accessor"] ?? "",
    } : {}),
    lease_id: () => secret["lease_id"] ?? "", lease_duration: () => secret["lease_duration"] ?? 0, renewable: () => secret["renewable"] ?? false, refresh_interval: () => secret["lease_duration"] ?? 0, request_id: () => secret["request_id"] ?? "",
  };
  if (Object.hasOwn(special, name)) return special[name]!();
  return data && Object.hasOwn(data, name) ? data[name] : undefined;
}

/** Prints one field and nothing else. */
export async function printField(context: Context, secret: Secret, name: string): Promise<void> {
  const value = findField(secret, name);
  if (value === undefined || value === null) throw new Fail(`Field ${JSON.stringify(name)} not present in secret`, 1);
  await printRaw(context, value);
}

export async function printRaw(context: Context, value: unknown): Promise<void> {
  if (context.format === "yaml") {
    const { toYaml } = await import("./yaml.ts");
    return context.io.out(toYaml(value));
  }
  const text = context.format === "json" || context.format === "pretty" ? toJson(value, true) : toText(value);
  context.io.out(context.io.stdoutIsTty ? `${text}\n` : text);
}

/** Prints a whole answer, or the field that `-field` names. */
export async function printAnswer(context: Context, secret: Secret): Promise<void> {
  if (secret.auth?.["mfa_requirement"]) context.warn("A login request was issued that is subject to MFA validation. Please make sure\nto validate the login by sending another request to sys/mfa/validate endpoint.\n");
  const field = context.flags.declares("field") ? context.flags.string("field") : "";
  await (field === "" ? printSecret(context, secret) : printField(context, secret, field));
}

/** Prints a list of names under a heading. */
export async function printKeys(context: Context, keys: readonly unknown[], heading = "Keys"): Promise<void> {
  if (context.format !== "table") return printStructured(context, keys);
  context.print([heading, "-".repeat(heading.length), ...keys.map(toText)].join("\n"));
}

export async function printTable(context: Context, headings: readonly string[], rows: readonly (readonly string[])[]): Promise<void> {
  context.print(headed(headings, rows));
}

/** A line for people. Programs that asked for JSON or YAML do not get it. */
export function done(context: Context, text: string): void {
  if (context.format === "table" || !context.flags.declares("format")) context.print(text);
}
