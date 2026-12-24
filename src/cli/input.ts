import { streamError } from "../util/json-problem.ts";
import { parseJson, isObject } from "../util/json.ts";
import { Fail, reason } from "./fail.ts";
import type { Io } from "./io.ts";
import { fileProblem } from "./http.ts";
import { quote } from "./values.ts";

async function readFileText(file: string): Promise<string> {
  const { readFile } = await import("node:fs/promises");
  const path = file.startsWith("~/") ? `${process.env["HOME"] ?? ""}${file.slice(1)}` : file;
  try {
    return (await readFile(path)).toString("utf8");
  } catch (error) {
    throw new Error(fileProblem("open", path, error));
  }
}

/** The object a text starts with. What follows it does not count. `null` stands for no data at all. */
function parseObject(text: string): Record<string, unknown> | null {
  let value: unknown;
  try {
    value = parseJson(text);
  } catch {
    const first = firstObject(text);
    if (first === undefined) throw new Error(jsonProblem(text));
    value = first;
  }
  if (value === null) return null;
  if (!isObject(value)) throw new Error(`json: cannot unmarshal ${Array.isArray(value) ? "array" : typeof value === "boolean" ? "bool" : typeof value === "string" ? "string" : "number"} into Go value of type map[string]interface {}`);
  return value;
}

/** Reads the first object of several that follow each other. */
function firstObject(text: string): unknown {
  let depth = 0;
  for (const found of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}]/gs)) {
    if (found[0] === "{") depth++;
    else if (found[0] === "}" && --depth === 0) {
      try {
        return parseJson(text.slice(0, found.index + 1));
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

/** The same words for broken JSON that scripts already look for. */
export function jsonProblem(text: string): string {
  return streamError(text);
}

/**
 * Reads "key=value" arguments. "key=@file" and "key=-" take the value from a file or from standard input, "@file" and
 * "-" alone stand for a JSON object. A key that comes twice becomes a list. Null stands for the JSON text "null".
 */
export async function readPairs(args: readonly string[], io: Io, what = "Failed to parse K=V data"): Promise<Record<string, unknown> | null> {
  const found = new Map<string, unknown>();
  let consumed = false;
  let empty = false;
  const stdin = async (): Promise<string> => {
    if (consumed) throw new Error("stdin already consumed");
    consumed = true;
    return (await io.readStdin()).toString("utf8");
  };
  for (const arg of args) {
    try {
      if (arg === "-" || arg.startsWith("@")) {
        const object = parseObject(arg === "-" ? await stdin() : await readFileText(arg.slice(1)));
        empty = object === null;
        for (const [key, value] of Object.entries(object ?? {})) found.set(key, value);
        continue;
      }
      const at = arg.indexOf("=");
      if (at < 0) throw new Error("format must be key=value");
      const key = arg.slice(0, at);
      const value = await pairValue(arg.slice(at + 1), stdin);
      found.set(key, found.has(key) ? [...[found.get(key)].flat(), value] : value);
    } catch (error) {
      throw new Fail(`${what}: invalid key/value pair ${quote(arg)}: ${reason(error)}`, 1);
    }
  }
  return empty && found.size === 0 ? null : Object.fromEntries(found);
}

async function pairValue(text: string, stdin: () => Promise<string>): Promise<string> {
  if (text === "-") return stdin();
  if (text.startsWith("@")) {
    try {
      return await readFileText(text.slice(1));
    } catch (error) {
      throw new Error(`error reading file: ${reason(error)}`);
    }
  }
  return text.startsWith("\\@") ? text.slice(1) : text;
}

/** "key=value" arguments as parameters of a query. */
export async function readQuery(args: readonly string[], io: Io, what?: string): Promise<Record<string, string[]>> {
  const { toJson } = await import("./values.ts");
  const pairs = (await readPairs(args, io, what)) ?? {};
  return Object.fromEntries(Object.entries(pairs).map(([key, value]) => [key, [value].flat().map((item) => (typeof item === "string" ? item : toJson(item)))]));
}
