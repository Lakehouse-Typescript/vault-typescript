import { goText } from "../../../logical/framework.ts";
import type { Response } from "../../../logical/types.ts";
import { internalError } from "../../../util/errors.ts";
import { isObject, isRawNumber, plainNumber } from "../../../util/json.ts";
import { Problem, breathe, type Severity } from "./types.ts";
import { quote } from "../../../util/quote.ts";

export type ItemKind = "string" | "int";

/** One entry of `batch_input` after a check of its types. */
export class BatchItem {
  readonly #values: ReadonlyMap<string, unknown>;

  constructor(values: ReadonlyMap<string, unknown>) {
    this.#values = values;
  }

  has(name: string): boolean {
    return this.#values.has(name);
  }

  text(name: string): string {
    const value = this.#values.get(name) as string | Problem | undefined;
    if (value instanceof Problem) throw value;
    return value ?? "";
  }

  number(name: string): number {
    return (this.#values.get(name) as number | undefined) ?? 0;
  }
}

function kind(value: unknown): string {
  if (value === null || value === undefined) return "<nil>";
  if (typeof value === "number" || isRawNumber(value)) return "json.Number";
  if (Array.isArray(value)) return "[]interface {}";
  if (isObject(value)) return "map[string]interface {}";
  return typeof value === "boolean" ? "bool" : "string";
}

const WRONG = Symbol("wrong");

function convert(value: unknown, wanted: ItemKind): unknown {
  const plain = plainNumber(value);
  if (wanted === "int") return typeof plain === "number" && Number.isSafeInteger(plain) ? plain : WRONG;
  return typeof plain === "string" ? plain : WRONG;
}

/** Like `convert`, and takes a number for text. */
const convertFreely = (value: unknown, wanted: ItemKind): unknown => wanted === "string" && typeof plainNumber(value) === "number" ? goText(value) : convert(value, wanted);

type Fields = Readonly<Record<string, ItemKind>>;

const decodingError = (problems: string[]): string => `${problems.length} error(s) decoding:\n\n${problems.sort().map((p) => `* ${p}`).join("\n")}`;

function mismatch(field: string, wanted: ItemKind, value: unknown, shown: boolean): string {
  if (wanted === "int" && typeof plainNumber(value) === "number") return `error decoding json.Number into ${field}: strconv.ParseInt: parsing ${quote(goText(value))}: invalid syntax`;
  return `'${field}' expected type '${wanted}', got unconvertible type '${kind(value)}'${shown ? `, value: '${goText(value)}'` : ""}`;
}

/** Reads the entries of the encrypt and decrypt endpoints, which insist on the exact types and on one field. */
export function strictBatch(input: unknown, fields: Fields, needed: string, purpose: string): BatchItem[] {
  const fail = (text: string) => internalError(`failed to parse batch input: ${text}`);
  if (!Array.isArray(input)) throw fail(`source data must be an array or slice, got ${kind(input)}`);
  const problems: string[] = [];
  const items = input.map((entry: unknown, i) => {
    if (!isObject(entry)) throw fail(`[${i}] expected a map, got '${kind(entry)}'`);
    const values = new Map<string, unknown>();
    for (const [name, wanted] of Object.entries(fields)) {
      if (!Object.hasOwn(entry, name)) {
        if (name === needed) problems.push(`'[${i}].${name}' missing ${purpose}`);
        continue;
      }
      const value = convert(entry[name], wanted);
      if (value === WRONG) problems.push(mismatch(`[${i}].${name}`, wanted, entry[name], false));
      else values.set(name, value);
    }
    return new BatchItem(values);
  });
  if (problems.length > 0) throw fail(decodingError(problems));
  return items;
}

const looseKind = (value: unknown): string => kind(value).replace(/^\[\].*/, "slice").replace(/^map.*/, "map").replace("json.Number", "string");

/** The entries of the other endpoints, before anyone looks at their fields. An empty entry can also be null. */
export function looseEntries(input: unknown, severity: Severity = "server"): Record<string, unknown>[] {
  if (!Array.isArray(input)) throw new Problem(`failed to parse batch input: '': source data must be an array or slice, got ${looseKind(input)}`, severity);
  const problems = input.flatMap((entry: unknown, i) => entry === null || isObject(entry) ? [] : [`'[${i}]' expected a map, got '${looseKind(entry)}'`]);
  if (problems.length > 0) throw new Problem(`failed to parse batch input: ${decodingError(problems)}`, severity);
  return input.map((entry: unknown) => (entry ?? {}) as Record<string, unknown>);
}

/** Fills the entries by `read`, which notes what is wrong. */
function looseBatch(input: unknown, read: (entry: Record<string, unknown>, index: number, values: Map<string, unknown>, problems: string[]) => void): BatchItem[] {
  const problems: string[] = [];
  const items = looseEntries(input).map((entry, i) => {
    const values = new Map<string, unknown>();
    read(entry, i, values, problems);
    return new BatchItem(values);
  });
  if (problems.length > 0) throw new Problem(`failed to parse batch input: ${decodingError(problems)}`, "server");
  return items;
}

/** Reads entries with known fields. Numbers count as text, and other fields don't matter. */
export function freeBatch(input: unknown, fields: Fields): BatchItem[] {
  return looseBatch(input, (entry, i, values, problems) => {
    for (const [name, wanted] of Object.entries(fields)) {
      const given = Object.hasOwn(entry, name) ? entry[name] ?? undefined : undefined;
      if (given === undefined) continue;
      const value = convertFreely(given, wanted);
      if (value === WRONG) problems.push(mismatch(`[${i}].${name}`, wanted, given, true));
      else values.set(name, value);
    }
  });
}

/** Reads entries where everything has to be text or a number, even what nobody asks for. */
export function textBatch(input: unknown): BatchItem[] {
  return looseBatch(input, (entry, i, values, problems) => {
    for (const [name, given] of Object.entries(entry)) {
      const value = given === null ? "" : convertFreely(given, "string");
      if (value === WRONG) problems.push(mismatch(`[${i}][${name}]`, "string", given, true));
      else values.set(name, value);
    }
  });
}

/** Takes nearly everything for text. What can't be text is a problem of its entry, not of the batch. */
export function lenientItem(entry: Readonly<Record<string, unknown>>): BatchItem {
  return new BatchItem(new Map(Object.entries(entry).map(([name, given]) => {
    const value = given === null ? "" : typeof given === "boolean" ? (given ? "1" : "0") : convertFreely(given, "string");
    return [name, value === WRONG ? new Problem(`failed to parse ${name} as a string: ${mismatch("", "string", given, true)}`) : value];
  })));
}

export interface BatchOutcome {
  readonly results: Record<string, unknown>[];
  readonly succeeded: number;
  readonly failures: ReadonlySet<Severity>;
}

/** Runs the entries one after the other. A failed one gets its text, with `blank` for the fields it would have had. */
export async function runBatch(items: readonly BatchItem[], blank: Record<string, unknown>, work: (item: BatchItem, index: number) => Promise<Record<string, unknown>>): Promise<BatchOutcome> {
  const results: Record<string, unknown>[] = [];
  const failures = new Set<Severity>();
  let succeeded = 0;
  for (const [i, item] of items.entries()) {
    await breathe();
    const reference = item.text("reference");
    try {
      results.push({ ...(await work(item, i)), reference });
      succeeded++;
    } catch (error) {
      if (!(error instanceof Problem)) throw error;
      failures.add(error.severity);
      results.push({ ...blank, error: error.message, reference });
    }
  }
  return { results, succeeded, failures };
}

/** The answer of encrypt and decrypt: a failed entry changes the status, and the caller may choose another one for a mix. */
export function batchAnswer({ results, succeeded, failures }: BatchOutcome, partialCode: number | undefined): Response {
  const data = { batch_results: results };
  if (!failures.has("caller") && !failures.has("server")) return { data };
  const failed = { data, status: failures.has("caller") ? 400 : 500, plainMount: true };
  if (partialCode === undefined || succeeded === 0) return failed;
  if (partialCode >= 200 && partialCode <= 599) return { ...failed, status: partialCode };
  return { ...failed, warnings: ["invalid HTTP response code override from partial_failure_response_code, reverting to 400"] };
}
