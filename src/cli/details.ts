import type { Context } from "./command.ts";
import { cell, printTable } from "./output.ts";

/** A table with one row per name and one column per field the server knows. */
export async function printDetails(context: Context, keys: readonly string[], info: Readonly<Record<string, Readonly<Record<string, unknown>>>>): Promise<void> {
  const fields = [...new Set(keys.flatMap((key) => Object.keys(info[key] ?? {})))].sort();
  await printTable(context, ["Keys", ...fields], keys.map((key) => [key, ...fields.map((field) => (info[key]?.[field] === undefined ? "" : cell(field, info[key][field])))]));
}
