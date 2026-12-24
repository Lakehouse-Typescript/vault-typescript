import { parseTimeNs, readDuration } from "../util/duration.ts";
import { LogicalError, badRequest, unsupportedOperation, unsupportedPath } from "../util/errors.ts";
import { isObject, isRawNumber, plainNumber } from "../util/json.ts";
import type { Storage } from "./storage.ts";
import type { LeasedAuth, LeasedSecret, Operation, Request, Response } from "./types.ts";
import { quote } from "../util/quote.ts";

export type FieldType =
  | "string" | "lowercase-string" | "int" | "int64" | "float" | "bool" | "map" | "kv-pairs" | "duration" | "signed-duration"
  | "list" | "string-list" | "comma-string-list" | "comma-int-list" | "name" | "header" | "time" | "any";

export interface FieldSpec {
  readonly type: FieldType;
  readonly description?: string;
  readonly default?: unknown;
  /** Read from the query string even when the request has a body. */
  readonly query?: boolean;
  readonly required?: boolean;
  readonly deprecated?: boolean;
  readonly allowed?: readonly unknown[];
}

export type Handler = (request: Request, data: FieldData) => Promise<Response | undefined | void> | Response | undefined | void;

export interface PathSpec {
  /** Regular expression for the whole path. Named groups become fields. Use the helpers below to build it. */
  readonly pattern: string;
  readonly fields?: Readonly<Record<string, FieldSpec>>;
  readonly operations: Partial<Record<Operation, Handler>>;
  /** Tells a create from an update. Without it, every write is an update. */
  readonly exists?: (request: Request, data: FieldData) => Promise<boolean> | boolean;
  readonly summary: string;
  readonly description?: string;
  /** Accept unknown fields without a warning. */
  readonly takesArbitraryInput?: boolean;
  /** Skip the conversion check up front, for paths that validate on their own. */
  readonly unchecked?: boolean;
}

/** A name of letters, digits, "_", "-" and ".", as most engines use for roles and keys. */
export function named(field: string): string {
  return `(?<${field}>\\w(?:[\\w.-]*\\w)?)`;
}

/** Like `named`, and "@" is fine too. */
export function namedWithAt(field: string): string {
  return `(?<${field}>\\w(?:[\\w.@-]*\\w)?)`;
}

/** Everything that is left, slashes included. */
export function rest(field: string): string {
  return `(?<${field}>.*)`;
}

/** An optional `/value` at the end, slashes included. */
export function optional(field: string): string {
  return `(?:/(?<${field}>.+))?`;
}

export interface SecretType {
  /** Called on renewal. Returning nothing extends the lease by the usual rules. */
  renew?(request: Request, secret: LeasedSecret): Promise<Response | undefined | void> | Response | undefined | void;
  revoke(request: Request, secret: LeasedSecret): Promise<void> | void;
}

export interface Backend {
  /** Text for `path-help` at the root of the mount. */
  readonly help: string;
  readonly paths: readonly PathSpec[];
  readonly special?: {
    /** Paths that work without a token. "*" at the end matches the rest, "+" one segment. */
    readonly unauthenticated?: readonly string[];
    /** Paths that need the sudo capability. */
    readonly sudo?: readonly string[];
    /** Paths whose body is passed on as raw bytes. */
    readonly binary?: readonly string[];
  };
  readonly secrets?: Readonly<Record<string, SecretType>>;
  /** Checks that a login is still good when its token is renewed. */
  renewAuth?(request: Request, auth: LeasedAuth): Promise<Response | undefined | void> | Response | undefined | void;
  /** Runs once after the mount became active, on the active node only. */
  initialize?(): Promise<void>;
  /** Runs about once a minute on the active node. */
  periodic?(): Promise<void>;
  /** Answer for a caller whose token does not open a path, for endpoints with an error format of their own. */
  denied?(path: string): Response | undefined;
  /** Stops timers and closes connections. */
  close?(): Promise<void> | void;
  /** Runs before the storage of the mount is deleted. */
  unmount?(): Promise<void>;
  /** Hides parts of an answer or changes a request before the core sees it. */
  readonly headersPassed?: readonly string[];
}

const EMPTY: Readonly<Record<string, FieldSpec>> = {};
const NULL_IS_ABSENT: ReadonlySet<FieldType> = new Set(["duration", "signed-duration", "map", "any", "time", "header"]);

/** Typed access to the fields of a request. */
export class FieldData {
  readonly raw: Record<string, unknown>;
  readonly specs: Readonly<Record<string, FieldSpec>>;
  readonly #cache = new Map<string, unknown>();

  constructor(raw: Record<string, unknown>, specs: Readonly<Record<string, FieldSpec>> = EMPTY) {
    this.raw = raw;
    this.specs = specs;
  }

  /**
   * True when the caller sent the field, even with an empty value. Null sets a field back to its zero value.
   * Only for a duration it means the same as leaving the field out.
   */
  has(name: string): boolean {
    if (!Object.hasOwn(this.raw, name) || this.raw[name] === undefined) return false;
    return this.raw[name] !== null || !(NULL_IS_ABSENT.has(this.specs[name]?.type ?? "any"));
  }

  /** Converted value, or undefined when the field was not sent. Defaults are not applied. */
  sent(name: string): unknown {
    return this.has(name) ? this.#value(name) : undefined;
  }

  #value(name: string): unknown {
    if (this.#cache.has(name)) return this.#cache.get(name);
    const spec = this.specs[name];
    // Where null counts as sent, it gives the zero value and not the default.
    const given = this.raw[name];
    const value = this.has(name) && given !== null ? convertField(name, spec?.type ?? "any", given) : defaultValue(spec && given === null && !NULL_IS_ABSENT.has(spec.type) ? { type: spec.type } : spec);
    this.#cache.set(name, value);
    return value;
  }

  string(name: string): string {
    return this.#value(name) as string;
  }

  number(name: string): number {
    return this.#value(name) as number;
  }

  bool(name: string): boolean {
    return this.#value(name) as boolean;
  }

  list(name: string): string[] {
    return this.#value(name) as string[];
  }

  map(name: string): Record<string, unknown> {
    return this.#value(name) as Record<string, unknown>;
  }

  pairs(name: string): Record<string, string> {
    return this.#value(name) as Record<string, string>;
  }

  any(name: string): unknown {
    return this.#value(name);
  }

  /** Converts every sent field, so that a wrong type is reported before anything happens. */
  validate(): void {
    for (const name of Object.keys(this.raw)) if (this.specs[name] && this.has(name)) this.#value(name);
  }
}

function defaultValue(spec: FieldSpec | undefined): unknown {
  if (!spec) return undefined;
  if (spec.default !== undefined) return spec.type === "duration" || spec.type === "signed-duration" ? convertField("", spec.type, spec.default) : structuredClone(spec.default);
  switch (spec.type) {
    case "string": case "lowercase-string": case "name": return "";
    case "int": case "int64": case "float": case "duration": case "signed-duration": return 0;
    case "bool": return false;
    case "map": case "kv-pairs": case "header": return {};
    case "list": case "string-list": case "comma-string-list": case "comma-int-list": return [];
    default: return undefined;
  }
}

const TYPE_NAMES: Record<string, string> = { string: "string", number: "json.Number", boolean: "bool" };

function kindOf(value: unknown): string {
  if (isRawNumber(value)) return "json.Number";
  if (Array.isArray(value)) return "[]interface {}";
  if (isObject(value)) return "map[string]interface {}";
  return TYPE_NAMES[typeof value] ?? typeof value;
}

/** The way error texts show a value. */
export function goText(value: unknown): string {
  if (isRawNumber(value)) return value.rawJSON;
  if (Array.isArray(value)) return `[${value.map(goText).join(" ")}]`;
  if (isObject(value)) return `map[${Object.keys(value).sort().map((k) => `${k}:${goText(value[k])}`).join(" ")}]`;
  return value === null ? "<nil>" : String(value);
}

/** An object, or a list of objects that are put together. Nothing counts as an empty object. */
function toMap(input: unknown, place: string, fail: (why: string) => LogicalError): Record<string, unknown> {
  if (input === null) return {};
  if (isObject(input)) return input;
  if (Array.isArray(input)) return Object.assign({}, ...input.map((item, i) => toMap(item, `${place}[${i}]`, fail))) as Record<string, unknown>;
  throw fail(`'${place}' expected a map, got '${typeof input === "boolean" ? "bool" : "string"}'`);
}

/** Settings that arrive unconverted: a list of objects counts as one object, everything else stays. */
export const mergeMaps = (value: unknown): unknown => (Array.isArray(value) && allMaps(value) ? toMap(value, "", badRequest) : value);

const allMaps = (list: readonly unknown[]): boolean => list.every((item) => item === null || isObject(item) || (Array.isArray(item) && allMaps(item)));

export function convertField(name: string, type: FieldType, input: unknown): unknown {
  const fail = (why: string): LogicalError => badRequest(`error converting input for field ${quote(name)}: ${why}`);
  const text = (value: unknown): string => {
    if (typeof value === "string") return value;
    if (isRawNumber(value)) return value.rawJSON;
    if (typeof value === "number") return String(value);
    if (typeof value === "boolean") return value ? "1" : "0";
    throw fail(`'' expected type 'string', got unconvertible type '${kindOf(value)}', value: '${goText(value)}'`);
  };
  const integer = (value: unknown, label = "int", place = ""): number => {
    const plain = plainNumber(value);
    if (typeof plain === "number") {
      const shown = goText(value);
      if (!/^-?\d+$/.test(shown)) throw fail(`cannot parse '${place}' as int: strconv.ParseInt: parsing "${shown}": invalid syntax`);
      if (Math.abs(plain) >= 2 ** 63) throw fail(`cannot parse '${place}' as int: strconv.ParseInt: parsing "${shown}": value out of range`);
      return plain;
    }
    if (typeof plain === "boolean") return plain ? 1 : 0;
    if (typeof plain === "string") {
      if (plain === "") return 0;
      if (!/^[+-]?(\d+|0[xX][\da-fA-F]+)$/.test(plain)) throw fail(`cannot parse '${place}' as int: strconv.ParseInt: parsing ${quote(plain)}: invalid syntax`);
      if (Math.abs(Number(plain)) >= 2 ** 63) throw fail(`cannot parse '${place}' as int: strconv.ParseInt: parsing ${quote(plain)}: value out of range`);
      return Number(plain);
    }
    throw fail(`'${place}' expected type '${label}', got unconvertible type '${kindOf(value)}', value: '${goText(value)}'`);
  };
  const texts = (list: readonly unknown[]): string[] => {
    const wrong = list.flatMap((value, i) => (Array.isArray(value) || isObject(value) ? [`* '[${i}]' expected type 'string', got unconvertible type '${kindOf(value)}', value: '${goText(value)}'`] : []));
    if (wrong.length > 0) throw fail(`${wrong.length} error(s) decoding:\n\n${wrong.join("\n")}`);
    return list.map((value) => (value === null ? "" : text(value)));
  };
  switch (type) {
    case "any": return input;
    case "string": return text(input);
    case "lowercase-string": return text(input).toLowerCase();
    case "name": {
      const value = text(input);
      if (!/^\w(?:[\w.-]*\w)?$/.test(value)) throw fail("field validation failed: must begin and end with alphanumeric characters");
      return value;
    }
    case "int": case "int64": return integer(input, type);
    case "float": {
      const plain = plainNumber(input);
      const value = typeof plain === "string" ? (plain === "" ? 0 : Number(plain)) : typeof plain === "boolean" ? Number(plain) : plain;
      if (typeof plain === "string" && Number.isNaN(value)) throw fail(`cannot parse '' as float: strconv.ParseFloat: parsing ${quote(plain)}: invalid syntax`);
      if (typeof value !== "number" || Number.isNaN(value)) throw fail(`'' expected type 'float64', got unconvertible type '${kindOf(input)}', value: '${goText(input)}'`);
      return value;
    }
    case "bool": {
      const plain = typeof plainNumber(input) === "number" ? goText(input) : input;
      if (typeof plain === "boolean") return plain;
      if (typeof plain === "string") {
        if (["1", "t", "T", "TRUE", "true", "True"].includes(plain)) return true;
        if (["0", "f", "F", "FALSE", "false", "False", ""].includes(plain)) return false;
        throw fail(`cannot parse '' as bool: strconv.ParseBool: parsing ${quote(plain)}: invalid syntax`);
      }
      throw fail(`'' expected type 'bool', got unconvertible type '${kindOf(input)}', value: '${goText(input)}'`);
    }
    case "duration": case "signed-duration": {
      const plain = typeof plainNumber(input) === "number" ? goText(input) : input;
      if (typeof plain !== "string") throw fail("could not parse duration from input");
      const ns = readDuration(plain);
      if (typeof ns === "string") throw fail(ns);
      const seconds = Number(ns / 1_000_000_000n);
      if (seconds < 0 && type === "duration") throw fail(`cannot provide negative value '${seconds}'`);
      return seconds;
    }
    case "map": return toMap(input, "", fail);
    case "kv-pairs": {
      // A list of objects counts as one object, and an empty list as an empty one.
      if (Array.isArray(input) && allMaps(input)) return convertField(name, type, toMap(input, "", fail));
      if (isObject(input)) {
        if (Object.values(input).some((v) => typeof v === "object" && v !== null && !isRawNumber(v))) throw fail(`1 error(s) decoding:\n\n* '[0]' expected type 'string', got unconvertible type 'map[string]interface {}', value: '${goText(input)}'`);
        return Object.fromEntries(Object.entries(input).map(([k, v]) => [k, v === null ? "" : text(v)]));
      }
      const nested = Array.isArray(input) ? input.findIndex((item) => typeof item === "object" && item !== null && !isRawNumber(item)) : -1;
      if (nested >= 0) throw fail(`1 error(s) decoding:\n\n* '[${nested}]' expected type 'string', got unconvertible type '${kindOf((input as unknown[])[nested])}', value: '${goText((input as unknown[])[nested])}'`);
      const items = (Array.isArray(input) ? input : [input]).map((item) => (item === null ? "" : text(item)));
      const out: Record<string, string> = {};
      for (const item of items) {
        const at = item.indexOf("=");
        if (at < 1) throw fail(`invalid key pair ${quote(item)}`);
        out[item.slice(0, at)] = item.slice(at + 1);
      }
      return out;
    }
    case "list": return Array.isArray(input) ? input : isObject(input) && Object.keys(input).length === 0 ? [] : [input];
    case "string-list": {
      if (Array.isArray(input)) return texts(input).map((item) => item.trim());
      return input === "" || isObject(input) && Object.keys(input).length === 0 ? [] : [texts([input])[0]!.trim()];
    }
    case "comma-string-list": {
      if (Array.isArray(input)) return texts(input).map((item) => item.trim());
      if (isObject(input) && Object.keys(input).length === 0) return [];
      const value = texts([input])[0]!;
      return value === "" ? [] : value.split(",").map((item) => item.trim());
    }
    case "comma-int-list": {
      const items = Array.isArray(input) ? input : typeof input === "string" ? (input === "" ? [] : input.split(",")) : isObject(input) && Object.keys(input).length === 0 ? [] : [input];
      const wrong: string[] = [];
      const numbers = items.map((item, i) => {
        // Enough to say what is wrong. Making an error takes time.
        if (wrong.length >= 1000) return 0;
        try {
          return item === null ? 0 : integer(item, "int", `[${i}]`);
        } catch (error) {
          if (error instanceof LogicalError) wrong.push(`* ${error.errors[0]!.slice(fail("").errors[0]!.length)}`);
          return 0;
        }
      });
      if (wrong.length > 0) throw fail(`${wrong.length} error(s) decoding:\n\n${wrong.join("\n")}`);
      return numbers;
    }
    case "header": {
      let value = input;
      if (typeof value === "string") {
        let decoded = value;
        if (!value.trimStart().startsWith("{")) decoded = Buffer.from(value, "base64").toString();
        try {
          value = JSON.parse(decoded);
        } catch {
          throw fail("can't parse the headers");
        }
      }
      if (!isObject(value)) throw fail(`'' expected a map, got '${kindOf(input)}'`);
      return Object.fromEntries(Object.entries(value).map(([k, v]) => [k, Array.isArray(v) ? v.map(text) : [text(v)]]));
    }
    case "time": {
      const plain = plainNumber(input);
      if (typeof plain === "number") return BigInt(Math.trunc(plain)) * 1_000_000_000n;
      if (typeof plain === "string") {
        if (/^\d+$/.test(plain)) return BigInt(plain) * 1_000_000_000n;
        const ns = parseTimeNs(plain);
        if (ns !== undefined) return ns;
      }
      throw fail(`parsing time ${quote(String(plain))}`);
    }
  }
}

/** What the path says, with undefined for an optional part that it leaves out. */
type Captures = Record<string, string | undefined>;

interface CompiledPath {
  readonly spec: PathSpec;
  readonly expression: RegExp;
  readonly captures: readonly string[];
}

/** Runs the requests of one backend. */
export class BackendRouter {
  readonly backend: Backend;
  readonly #paths: CompiledPath[];
  /** Paths by their first word, so that a big backend doesn't try every expression. */
  readonly #byWord = new Map<string, CompiledPath[]>();
  readonly #open: PathMatcher;
  readonly #sudo: PathMatcher;
  readonly #binary: PathMatcher;

  constructor(backend: Backend) {
    this.backend = backend;
    this.#paths = backend.paths.map((spec) => ({
      spec,
      expression: new RegExp(`^(?:${spec.pattern})$`, "s"),
      captures: [...spec.pattern.matchAll(/\(\?<(\w+)>/g)].map((m) => m[1]!),
    }));
    this.#open = new PathMatcher(backend.special?.unauthenticated ?? []);
    this.#sudo = new PathMatcher(backend.special?.sudo ?? []);
    this.#binary = new PathMatcher(backend.special?.binary ?? []);
  }

  isUnauthenticated(path: string): boolean {
    return this.#open.matches(path);
  }

  needsSudo(path: string): boolean {
    return this.#sudo.matches(path);
  }

  isBinary(path: string): boolean {
    return this.#binary.matches(path);
  }

  #candidates(path: string): CompiledPath[] {
    const word = /^[\w.-]*/.exec(path)![0];
    let found = this.#byWord.get(word);
    if (!found) {
      found = this.#paths.filter(({ spec }) => {
        const literal = /^[\w-]+(?=$|\/)/.exec(spec.pattern);
        return !literal || literal[0] === word;
      });
      if (this.#byWord.size < 1000) this.#byWord.set(word, found);
    }
    return found;
  }

  #route(path: string, operation: Operation): { compiled: CompiledPath; captures: Captures } | undefined {
    const listing = operation === "list" || operation === "scan";
    const target = listing && path.endsWith("/") ? path.slice(0, -1) : path;
    let fallback: { compiled: CompiledPath; captures: Captures } | undefined;
    for (const compiled of this.#candidates(target)) {
      const match = compiled.expression.exec(target);
      if (!match) continue;
      const captures: Captures = { ...match.groups };
      const result = { compiled, captures };
      // The path of a list ends with a slash. A path without lists only counts when it takes that slash too.
      if (listing && !compiled.spec.operations[operation] && !compiled.expression.test(`${target}/`)) continue;
      const known = compiled.spec.operations[operation] ?? (operation === "create" ? compiled.spec.operations.update : undefined);
      if (known || operation === "help") return result;
      fallback ??= result;
    }
    return fallback;
  }

  #data(request: Request, compiled: CompiledPath, captures: Captures): FieldData {
    const { fields } = compiled.spec;
    const data = { ...request.data };
    if (request.query) for (const [name, value] of Object.entries(request.query)) if (fields?.[name]?.query && data[name] === undefined) data[name] = value;
    // The path has the last word on its own fields, also on the ones it leaves out.
    for (const [name, value] of Object.entries(captures)) {
      if (value === undefined) delete data[name];
      else data[name] = value;
    }
    return new FieldData(data, fields);
  }

  /** Decides whether a write is a create or an update. */
  async writeOperation(request: Request): Promise<"create" | "update"> {
    const route = this.#route(request.path, "update");
    if (!route?.compiled.spec.exists) return "update";
    const data = this.#data(request, route.compiled, route.captures);
    if (!route.compiled.spec.unchecked) data.validate();
    return (await route.compiled.spec.exists(request, data)) ? "update" : "create";
  }

  /** The path description for help and OpenAPI. */
  describe(path: string): PathSpec | undefined {
    return this.#route(path, "help")?.compiled.spec;
  }

  async handle(request: Request): Promise<Response | undefined> {
    const route = this.#route(request.path, request.operation);
    if (!route) throw unsupportedPath();
    const { compiled, captures } = route;
    const { operations } = compiled.spec;
    const handler = operations[request.operation] ?? (request.operation === "create" ? operations.update : undefined);
    if (!handler) throw unsupportedOperation();
    const data = this.#data(request, compiled, captures);
    if (!compiled.spec.unchecked) {
      try {
        data.validate();
      } catch (error) {
        throw error instanceof LogicalError ? badRequest(`Field validation failed: ${error.message}`) : error;
      }
    }
    const response = (await handler(request, data)) ?? undefined;
    if (response && !compiled.spec.takesArbitraryInput && !response.raw && request.operation !== "list") {
      const ignored: string[] = [];
      const replaced: string[] = [];
      for (const name of Object.keys(request.data)) {
        if (Object.hasOwn(captures, name)) {
          if (request.data[name] !== null) replaced.push(name);
        } else if (!compiled.spec.fields?.[name]) ignored.push(name);
      }
      if (ignored.length > 0) (response.warnings ??= []).push(`Endpoint ignored these unrecognized parameters: [${ignored.sort().join(" ")}]`);
      if (replaced.length > 0) (response.warnings ??= []).push(`Endpoint replaced the value of these parameters with the values captured from the endpoint's path: [${replaced.sort().join(" ")}]`);
    }
    return response;
  }
}

/** Matches the path lists in `special`. */
export class PathMatcher {
  readonly #exact = new Set<string>();
  readonly #prefixes: string[] = [];
  readonly #segments: { parts: string[]; glob: boolean }[] = [];

  constructor(patterns: readonly string[]) {
    for (const pattern of patterns) {
      const glob = pattern.endsWith("*");
      const bare = glob ? pattern.slice(0, -1) : pattern;
      if (bare.split("/").includes("+")) this.#segments.push({ parts: bare.split("/"), glob });
      else if (glob) this.#prefixes.push(bare);
      else this.#exact.add(bare);
    }
  }

  matches(path: string): boolean {
    if (this.#exact.has(path) || this.#prefixes.some((prefix) => path.startsWith(prefix))) return true;
    if (this.#segments.length === 0) return false;
    const have = path.split("/");
    return this.#segments.some(({ parts, glob }) => {
      if (glob ? have.length < parts.length : have.length !== parts.length) return false;
      return parts.every((part, i) => part === "+" ? have[i] !== "" : glob && i === parts.length - 1 ? have[i]!.startsWith(part) : have[i] === part);
    });
  }
}

/** Answer of a list. An empty one is a 404, so nothing is returned for it. */
export function listResponse(keys: string[], keyInfo?: Record<string, unknown>): Response {
  if (keys.length === 0) throw new LogicalError(404, []);
  return { data: keyInfo ? { key_info: keyInfo, keys } : { keys } };
}

export type { Storage };
