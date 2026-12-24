type RawJson = { rawJSON: string };
const JsonExtra = JSON as unknown as {
  parse(text: string, reviver: (key: string, value: unknown, context: { source?: string }) => unknown): unknown;
  rawJSON(text: string): RawJson;
  isRawJSON(value: unknown): boolean;
};

/** Numbers a double can't hold exactly: long digit runs, decimals with a trailing zero, exponents. */
const RISKY_NUMBER = /\d{16}|\.\d*0(?!\d)|\d[eE][+-]?\d/;

/**
 * Parses JSON and keeps numbers that JavaScript would change as raw JSON, so that a secret comes back
 * digit for digit.
 */
export function parseJson(text: string): unknown {
  if (!RISKY_NUMBER.test(text)) return JSON.parse(text);
  return JsonExtra.parse(text, (_key, value, context) => {
    if (typeof value !== "number" || context.source === undefined) return value;
    return String(value) === context.source ? value : JsonExtra.rawJSON(context.source);
  });
}

export function isRawNumber(value: unknown): value is RawJson {
  return JsonExtra.isRawJSON(value);
}

/** Turns a kept raw number back into a normal one. */
export function plainNumber(value: unknown): unknown {
  return isRawNumber(value) ? Number(value.rawJSON) : value;
}

export function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value) && !isRawNumber(value);
}

/** JSON with keys in order, for places where the exact text matters, such as signatures and hashes. */
export function stableStringify(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map((v) => stableStringify(v ?? null)).join(",")}]`;
  if (isObject(value) && typeof (value as { toJSON?: unknown }).toJSON !== "function") {
    const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify(value[k])}`).join(",")}}`;
  }
  return JSON.stringify(value) ?? "null";
}
