import { parseTtl } from "../util/duration.ts";
import { LogicalError, badRequest, multiError } from "../util/errors.ts";
import { HclError, hclBlocks, hclToValue, parseHcl, type HclObject, type HclValue } from "../util/hcl.ts";
import { isObject, isRawNumber } from "../util/json.ts";
import type { Operation } from "../logical/types.ts";
import { quote } from "../util/quote.ts";

export type Capability = "create" | "read" | "update" | "delete" | "list" | "sudo" | "deny" | "patch" | "subscribe" | "recover" | "scan";

const CAPABILITIES = new Set<string>(["create", "read", "update", "delete", "list", "sudo", "deny", "patch", "subscribe", "recover", "scan"]);
/** Meaning of the old one-word `policy` setting. */
const LEGACY: Record<string, Capability[]> = {
  deny: ["deny"],
  read: ["read", "list"],
  write: ["create", "read", "update", "delete", "list"],
  sudo: ["create", "read", "update", "delete", "list", "sudo"],
};
const PATH_KEYS = new Set([
  "comment", "policy", "capabilities", "allowed_parameters", "denied_parameters", "required_parameters", "min_wrapping_ttl",
  "max_wrapping_ttl", "mfa_methods", "control_group", "subscribe_event_types", "expiration", "pagination_limit",
  "list_scan_response_keys_filter_path",
]);

export interface PathRule {
  /** Pattern without the "*" at the end. */
  readonly path: string;
  readonly glob: boolean;
  readonly segments: boolean;
  readonly capabilities: ReadonlySet<Capability>;
  readonly allowed: ReadonlyMap<string, readonly unknown[]> | undefined;
  readonly denied: ReadonlyMap<string, readonly unknown[]> | undefined;
  readonly required: readonly string[];
  readonly minWrappingTtl: number;
  readonly maxWrappingTtl: number;
  /** Largest page a list may return; 0 means no limit. */
  readonly paginationLimit: number;
  readonly templated: boolean;
}

export interface Policy {
  readonly name: string;
  readonly raw: string;
  readonly rules: readonly PathRule[];
  readonly templated: boolean;
}

function problem(text: string): LogicalError {
  return badRequest(`failed to parse policy: ${text}`);
}

function stringList(node: HclValue): string[] {
  if (node.kind !== "list") throw new HclError(node.line, node.column, "unknown slice type: *ast.LiteralType");
  return node.items.map((item, i) => {
    if (item.kind === "list" || item.kind === "object") throw new HclError(item.line, item.column, `root.Capabilities[${i}]: unknown type for string *ast.${item.kind === "list" ? "ListType" : "ObjectType"}`);
    return item.kind === "number" ? item.text : String(item.value);
  });
}

function parameterMap(node: HclValue, name: string): Map<string, unknown[]> {
  if (node.kind !== "object" && !(node.kind === "list" && node.items.every((item) => item.kind === "object"))) {
    throw new HclError(node.line, node.column, `root.${name}: not an object type for map (*ast.${node.kind === "list" ? "ListType" : "LiteralType"})`);
  }
  const map = new Map<string, unknown[]>();
  for (const object of node.kind === "list" ? node.items : [node]) {
    if (object.kind !== "object") throw new HclError(object.line, object.column, "expected a map of parameters");
    for (const item of object.items) {
      if (item.value.kind !== "list") throw new HclError(item.value.line, item.value.column, "unknown slice type: *ast.LiteralType");
      map.set(item.keys[0]!.text.toLowerCase(), item.value.items.map(hclToValue));
    }
  }
  return map;
}

/** Reads a policy document. Throws the 400 a client gets for a broken one. */
export function parsePolicy(name: string, raw: string): Policy {
  let root: HclObject;
  try {
    root = parseHcl(raw);
  } catch (error) {
    if (error instanceof HclError) throw problem(error.message);
    throw error;
  }
  const unknown = root.items.map((item) => item.keys[0]!).filter((key) => key.text !== "name" && key.text !== "path");
  if (unknown.length > 0) throw problem(multiError(...unknown.map((key) => `invalid key "${key.text}" on line ${key.line}`)));
  for (const { keys, value } of root.items) {
    if (keys[0]!.text === "path" && keys.length === 1 && value.kind !== "object") throw problem(`path "path": cannot check HCL keys of type *ast.${value.kind === "list" ? "ListType" : "LiteralType"}`);
  }
  const rules: PathRule[] = [];
  for (const block of hclBlocks(root, "path", true)) {
    const label = block.label!;
    try {
      rules.push(parseRule(label, block.body));
    } catch (error) {
      if (error instanceof HclError) throw problem(`path "${label}": ${error.message}`);
      throw error;
    }
  }
  return { name, raw, rules, templated: rules.some((r) => r.templated) };
}

function parseRule(label: string, body: HclValue): PathRule {
  if (body.kind !== "object") throw new HclError(body.line, body.column, "expected a block");
  const fields = new Map<string, HclValue>();
  const unknown: string[] = [];
  for (const item of body.items) {
    const key = item.keys[0]!;
    if (!PATH_KEYS.has(key.text)) unknown.push(`path "${label}": invalid key "${key.text}" on line ${key.line}`);
    fields.set(key.text, item.value);
  }
  if (unknown.length > 0) throw problem(multiError(...unknown));

  let path = label.startsWith("/") ? label.slice(1) : label;
  if (path.includes("+*")) throw problem(`path ${quote(label)}: invalid use of wildcards ('+*' is forbidden)`);
  const glob = path.endsWith("*");
  if (glob) path = path.slice(0, -1);
  const segments = path.split("/").includes("+");

  const capabilities = new Set<Capability>();
  const legacy = fields.get("policy");
  if (legacy) {
    const value = legacy.kind === "string" ? legacy.value : legacy.kind === "number" ? legacy.text : "";
    if (value !== "") {
      if (!LEGACY[value]) throw problem(`path "${label}": invalid policy "${value}"`);
      for (const capability of LEGACY[value]) capabilities.add(capability);
    }
  }
  const list = fields.get("capabilities");
  for (const capability of list ? stringList(list) : []) {
    if (!CAPABILITIES.has(capability)) throw problem(`path "${label}": invalid capability ${quote(capability)}`);
    capabilities.add(capability as Capability);
  }
  // Deny wins over everything else in the same block.
  if (capabilities.has("deny")) {
    capabilities.clear();
    capabilities.add("deny");
  }

  const ttl = (key: string): number => {
    const node = fields.get(key);
    if (!node) return 0;
    const value = hclToValue(node);
    try {
      return parseTtl(value);
    } catch (error) {
      throw problem(`error parsing ${key}: ${(error as Error).message}`);
    }
  };
  const minWrappingTtl = ttl("min_wrapping_ttl");
  const maxWrappingTtl = ttl("max_wrapping_ttl");
  if (maxWrappingTtl !== 0 && minWrappingTtl !== 0 && maxWrappingTtl < minWrappingTtl) throw problem("max_wrapping_ttl cannot be less than min_wrapping_ttl");

  const allowed = fields.get("allowed_parameters");
  const denied = fields.get("denied_parameters");
  const required = fields.get("required_parameters");
  const limit = fields.get("pagination_limit");
  const limitText = limit?.kind === "number" ? limit.text : limit?.kind === "string" ? limit.value : limit ? "" : "0";
  if (!/^[+-]?\d+$/.test(limitText)) throw problem(`path "${label}": pagination_limit has to be a whole number`);
  return {
    path, glob, segments, capabilities, minWrappingTtl, maxWrappingTtl,
    allowed: allowed && parameterMap(allowed, "allowed_parameters"),
    denied: denied && parameterMap(denied, "denied_parameters"),
    required: required ? stringList(required).map((name) => name.toLowerCase()) : [],
    paginationLimit: Math.max(0, Number(limitText)),
    templated: path.includes("{{"),
  };
}

/** Identity facts that templates in policies and engines can use. */
export interface TemplateIdentity {
  readonly entity?: {
    readonly id: string;
    readonly name: string;
    readonly metadata: Record<string, string> | null;
    readonly aliases: readonly {
      readonly mountAccessor: string;
      readonly id: string;
      readonly name: string;
      readonly metadata: Record<string, string> | null;
      readonly customMetadata: Record<string, string> | null;
    }[];
  };
  readonly groups: readonly { readonly id: string; readonly name: string; readonly metadata: Record<string, string> | null; readonly namespaceId: string }[];
}

/** Value of one template expression such as `identity.entity.name`, or undefined when there is none. */
export function resolveTemplate(expression: string, identity: TemplateIdentity | undefined): string | undefined {
  const parts = expression.trim().split(".");
  if (parts[0] !== "identity") return undefined;
  if (parts[1] === "entity") {
    const entity = identity?.entity;
    if (!entity) return undefined;
    if (parts[2] === "id" && parts.length === 3) return entity.id;
    if (parts[2] === "name" && parts.length === 3) return entity.name;
    if (parts[2] === "metadata") return entity.metadata?.[parts.slice(3).join(".")];
    if (parts[2] === "aliases") {
      const alias = entity.aliases.find((a) => a.mountAccessor === parts[3]);
      if (!alias) return undefined;
      if (parts[4] === "id") return alias.id;
      if (parts[4] === "name") return alias.name;
      if (parts[4] === "metadata") return alias.metadata?.[parts.slice(5).join(".")];
      if (parts[4] === "custom_metadata") return alias.customMetadata?.[parts.slice(5).join(".")];
    }
    return undefined;
  }
  if (parts[1] === "groups" && (parts[2] === "ids" || parts[2] === "names")) {
    // Group names may hold dots, so the field is looked for from the end.
    const rest = parts.slice(3).join(".");
    const match = /^(.+?)\.(id|name|metadata\..+)$/.exec(rest);
    if (!match) return undefined;
    const group = identity?.groups.find((g) => (parts[2] === "ids" ? g.id : g.name) === match[1]);
    if (!group) return undefined;
    if (match[2] === "id") return group.id;
    if (match[2] === "name") return group.name;
    return group.metadata?.[match[2]!.slice("metadata.".length)];
  }
  return undefined;
}

/** Fills in `{{...}}`. Returns undefined when a value is missing. */
export function renderTemplate(text: string, identity: TemplateIdentity | undefined, check?: (value: string) => boolean): string | undefined {
  let failed = false;
  const out = text.replace(/\{\{(.*?)\}\}/g, (_all, expression: string) => {
    const value = resolveTemplate(expression, identity);
    if (value === undefined || value === "" || (check && !check(value))) failed = true;
    return value ?? "";
  });
  return failed || out.includes("{{") || out.includes("}}") ? undefined : out;
}

/** What the matching rules of all policies allow on one pattern. */
interface Permission {
  capabilities: Set<Capability>;
  allowed: Map<string, readonly unknown[]> | undefined;
  denied: Map<string, readonly unknown[]> | undefined;
  required: Set<string>;
  minWrappingTtl: number;
  maxWrappingTtl: number;
  paginationLimit: number;
}

interface Pattern {
  readonly path: string;
  readonly glob: boolean;
  readonly parts: readonly string[] | undefined;
  readonly permission: Permission;
}

const denies = (pattern: Pattern): boolean => pattern.permission.capabilities.has("deny");
const lists = (pattern: Pattern): boolean => pattern.permission.capabilities.has("list");

function mergeParameters(into: Map<string, readonly unknown[]> | undefined, from: ReadonlyMap<string, readonly unknown[]>): Map<string, readonly unknown[]> {
  const merged = into ?? new Map<string, readonly unknown[]>();
  for (const [name, values] of from) {
    const have = merged.get(name);
    // An empty list means "any value" and stays the widest rule.
    if (have === undefined) merged.set(name, values);
    else if (have.length === 0 || values.length === 0) merged.set(name, []);
    else merged.set(name, [...have, ...values]);
  }
  return merged;
}

/** Positive when `a` is the more specific pattern, zero when only the spelling differs. */
function compareSpecificity(a: Pattern, b: Pattern): number {
  const exactA = !a.glob && !a.parts;
  const exactB = !b.glob && !b.parts;
  if (exactA !== exactB) return exactA ? 1 : -1;
  if (exactA) return 0;
  const wildcard = (p: Pattern): number => {
    if (!p.parts) return p.path.length;
    let at = 0;
    for (const part of p.parts) {
      if (part === "+") return at;
      at += part.length + 1;
    }
    return p.path.length;
  };
  const first = wildcard(a) - wildcard(b);
  if (first !== 0) return first;
  if (a.glob !== b.glob) return a.glob ? -1 : 1;
  const plus = (p: Pattern): number => p.parts?.filter((s) => s === "+").length ?? 0;
  if (plus(a) !== plus(b)) return plus(b) - plus(a);
  return a.path.length - b.path.length;
}

function moreSpecific(a: Pattern, b: Pattern): boolean {
  const order = compareSpecificity(a, b);
  if (order !== 0) return order > 0;
  // Two spellings of the same pattern: the deny wins.
  if (a.path.toLowerCase() === b.path.toLowerCase() && denies(a) !== denies(b)) return denies(a);
  return a.path > b.path;
}

function matchesSegments(pattern: Pattern, parts: readonly string[]): boolean {
  const wanted = pattern.parts!;
  if (pattern.glob ? parts.length < wanted.length : parts.length !== wanted.length) return false;
  for (let i = 0; i < wanted.length; i++) {
    const want = wanted[i]!;
    const have = parts[i]!;
    if (want === "+") continue;
    if (pattern.glob && i === wanted.length - 1) return have.startsWith(want);
    if (want !== have) return false;
  }
  return true;
}

/** Rules arranged for quick lookup. */
class PatternIndex {
  readonly exact = new Map<string, Pattern>();
  readonly prefixes = new Map<string, Pattern>();
  readonly segments = new Map<string, Pattern>();
  #lengths: number[] = [];

  add(path: string, rule: PathRule): Permission {
    const id = rule.glob ? `${path}*` : path;
    const target = rule.segments ? this.segments : rule.glob ? this.prefixes : this.exact;
    let pattern = target.get(rule.segments ? id : path);
    if (!pattern) {
      pattern = {
        path, glob: rule.glob, parts: rule.segments ? path.split("/") : undefined,
        permission: { capabilities: new Set(), allowed: undefined, denied: undefined, required: new Set(), minWrappingTtl: 0, maxWrappingTtl: 0, paginationLimit: 0 },
      };
      target.set(rule.segments ? id : path, pattern);
      if (target === this.prefixes) this.#lengths = [...new Set([...this.prefixes.keys()].map((k) => k.length))].sort((a, b) => b - a);
    }
    return pattern.permission;
  }

  /** The longest prefix and all patterns with "+" that cover a path. */
  covering(path: string): Pattern[] {
    const out: Pattern[] = [];
    for (const length of this.#lengths) {
      if (length > path.length) continue;
      const prefix = this.prefixes.get(path.slice(0, length));
      if (prefix) {
        out.push(prefix);
        break;
      }
    }
    if (this.segments.size > 0) {
      const parts = path.split("/");
      for (const pattern of this.segments.values()) if (matchesSegments(pattern, parts)) out.push(pattern);
    }
    return out;
  }
}

function mostSpecific(patterns: readonly Pattern[]): Pattern | undefined {
  let best: Pattern | undefined;
  for (const pattern of patterns) if (!best || moreSpecific(pattern, best)) best = pattern;
  return best;
}

export interface AclCheck {
  readonly operation: Operation;
  readonly path: string;
  readonly data?: Record<string, unknown> | undefined;
  /** Wrapping TTL in seconds; undefined when the answer will not be wrapped. */
  readonly wrapTtl?: number | undefined;
}

export interface AclResult {
  readonly allowed: boolean;
  readonly sudo: boolean;
  readonly root: boolean;
  /** Most entries of a list the caller gets, 0 for all. */
  readonly paginationLimit: number;
}

export interface NamespacedPolicy {
  readonly policy: Policy;
  /** Path of the namespace the policy lives in, "" or ending in "/". */
  readonly namespacePath: string;
}

const OPERATION_CAPABILITY: Partial<Record<Operation, Capability>> = {
  read: "read", create: "create", update: "update", delete: "delete", list: "list", scan: "scan", patch: "patch", recover: "recover",
};

/** The page size that counts: the one that was sent when the rule allows it, else that of the rule. Undefined refuses the request. */
function pageLimit(permission: Permission, sent: unknown): number | undefined {
  const most = permission.paginationLimit;
  if (sent === undefined) return permission.required.has("limit") ? undefined : most;
  const text = typeof sent === "object" ? ((sent as { rawJSON?: string } | null)?.rawJSON ?? "") : String(sent).toLowerCase();
  if (most === 0 || text === "max" || Number(text) === 0) return most;
  const wanted = Number(text);
  return Number.isInteger(wanted) && wanted > 0 && wanted <= most ? wanted : undefined;
}

/** The combined rights of one token. */
export class Acl {
  readonly root: boolean;
  readonly #rules = new PatternIndex();
  /** Deny rules in lower case: a deny also covers other spellings of its path. */
  readonly #denials = new PatternIndex();

  constructor(policies: readonly NamespacedPolicy[], identity?: TemplateIdentity, denySlashInTemplates = false) {
    this.root = policies.some((p) => p.policy.name === "root" && p.namespacePath === "");
    for (const { policy, namespacePath } of policies) {
      if (policy.name === "root") {
        // Inside a namespace, root reaches this namespace and everything below it.
        if (namespacePath !== "") this.#add(namespacePath, { ...EVERYTHING });
        continue;
      }
      for (const rule of policy.rules) {
        let path = rule.path;
        let effective = rule;
        if (rule.templated) {
          const deny = rule.capabilities.has("deny");
          const rendered = renderTemplate(rule.path, identity, (value) => !/[*+]/.test(value) && (deny || !denySlashInTemplates || !value.includes("/")));
          if (rendered !== undefined) path = rendered;
          else if (deny) {
            // A deny that can't be filled in covers all it might have meant.
            path = rule.path.slice(0, rule.path.indexOf("{{"));
            effective = { ...rule, glob: true, segments: path.split("/").includes("+") };
          } else continue;
        }
        this.#add(namespacePath + path, effective);
      }
    }
  }

  #add(path: string, rule: PathRule): void {
    if (rule.capabilities.has("deny")) this.#denials.add(path.toLowerCase(), rule).capabilities.add("deny");
    const into = this.#rules.add(path, rule);
    if (into.capabilities.has("deny")) return;
    if (rule.capabilities.has("deny")) {
      into.capabilities = new Set(["deny"]);
      into.allowed = into.denied = undefined;
      into.required.clear();
      return;
    }
    for (const capability of rule.capabilities) into.capabilities.add(capability);
    // Among several policies the wider wrapping window wins.
    if (rule.minWrappingTtl > 0) into.minWrappingTtl = into.minWrappingTtl === 0 ? rule.minWrappingTtl : Math.min(into.minWrappingTtl, rule.minWrappingTtl);
    if (rule.maxWrappingTtl > 0) into.maxWrappingTtl = Math.max(into.maxWrappingTtl, rule.maxWrappingTtl);
    if (rule.paginationLimit > 0) into.paginationLimit = into.paginationLimit === 0 ? rule.paginationLimit : Math.min(into.paginationLimit, rule.paginationLimit);
    if (rule.allowed) into.allowed = mergeParameters(into.allowed, rule.allowed);
    if (rule.denied) into.denied = mergeParameters(into.denied, rule.denied);
    for (const name of rule.required) into.required.add(name);
  }

  /**
   * The rule that decides on a path. A rule without "*" and "+" goes first, written with or without the slash at the end.
   * After it the most specific pattern counts, and a deny that is at least as specific always wins.
   */
  #find(path: string, operation: Operation | undefined): Permission | undefined {
    if (this.root) return undefined;
    const low = path.toLowerCase();
    const exact = this.#denials.exact.get(low) ?? this.#rules.exact.get(path);
    if (exact) return exact.permission;
    const other = path.endsWith("/") ? path.slice(0, -1) : `${path}/`;
    const lowOther = other.toLowerCase();
    let second = this.#rules.exact.get(other);
    if (operation === "list" || operation === "scan" || (operation === undefined && path.endsWith("/"))) {
      second = this.#denials.exact.get(lowOther) ?? second;
      if (second) return second.permission;
      const all = [...this.#rules.covering(path), ...this.#rules.covering(other)];
      const top = mostSpecific(all);
      // A folder can be listed when any of its patterns says so, unless a deny is closer.
      const found = !top || lists(top) ? top : (mostSpecific(all.filter((p) => lists(p) || denies(p))) ?? top);
      return mostSpecific([...(found ? [found] : []), ...this.#denials.covering(low), ...this.#denials.covering(lowOther)])?.permission;
    }
    const denied = mostSpecific(this.#denials.covering(low));
    if (second) return (denied ?? second).permission;
    return mostSpecific([...this.#rules.covering(path), ...(denied ? [denied] : []), ...this.#rules.covering(other).filter((p) => p.parts && !p.glob && denies(p))])?.permission;
  }

  check(request: AclCheck): AclResult {
    if (this.root) return { allowed: true, sudo: true, root: true, paginationLimit: 0 };
    const no: AclResult = { allowed: false, sudo: false, root: false, paginationLimit: 0 };
    const permission = this.#find(request.path, request.operation);
    if (!permission || permission.capabilities.has("deny")) return no;
    const sudo = permission.capabilities.has("sudo");
    const needed = OPERATION_CAPABILITY[request.operation];
    if (needed) {
      const scanByList = needed === "scan" && permission.capabilities.has("list") && permission.capabilities.has("scan");
      if (!permission.capabilities.has(needed) && !scanByList) return { ...no, sudo };
    }
    const { minWrappingTtl: min, maxWrappingTtl: max } = permission;
    if (max > 0 && (request.wrapTtl === undefined || request.wrapTtl > max)) return { ...no, sudo };
    if (min > 0 && (request.wrapTtl === undefined || request.wrapTtl < min)) return { ...no, sudo };
    if (min > 0 && max > 0 && max < min) return { ...no, sudo };
    if (request.operation === "create" || request.operation === "update" || request.operation === "patch" || request.operation === "read") {
      if (!parametersAllowed(permission, request.data ?? {})) return { ...no, sudo };
    }
    if (request.operation !== "list" && request.operation !== "scan") return { allowed: true, sudo, root: false, paginationLimit: 0 };
    const paginationLimit = pageLimit(permission, request.data?.["limit"]);
    return paginationLimit === undefined ? { ...no, sudo } : { allowed: true, sudo, root: false, paginationLimit };
  }

  /** Names shown by the capabilities endpoints. */
  capabilities(path: string): string[] {
    if (this.root) return ["root"];
    const permission = this.#find(path, undefined);
    if (!permission || permission.capabilities.size === 0 || permission.capabilities.has("deny")) return ["deny"];
    return [...permission.capabilities].sort();
  }

  /** True when some rule gives access at or below the prefix. Decides which mounts a user gets to see. */
  hasAccessBelow(prefix: string): boolean {
    if (this.root) return true;
    const useful = (p: Pattern): boolean => p.permission.capabilities.size > 0 && !p.permission.capabilities.has("deny");
    for (const pattern of this.#rules.exact.values()) if (pattern.path.startsWith(prefix) && useful(pattern)) return true;
    for (const pattern of this.#rules.prefixes.values()) if ((pattern.path.startsWith(prefix) || prefix.startsWith(pattern.path)) && useful(pattern)) return true;
    const parts = prefix.replace(/\/$/, "").split("/");
    for (const pattern of this.#rules.segments.values()) {
      if (!useful(pattern)) continue;
      const wanted = pattern.parts!;
      const shared = Math.min(parts.length, wanted.length);
      let fits = pattern.glob || wanted.length >= parts.length;
      for (let i = 0; i < shared && fits; i++) {
        if (wanted[i] === "+") continue;
        fits = pattern.glob && i === wanted.length - 1 ? parts[i]!.startsWith(wanted[i]!) : wanted[i] === parts[i];
      }
      if (fits) return true;
    }
    return false;
  }

  /** All rules, in the layout of the resultant-acl endpoint. */
  describe(): { exact_paths: Record<string, unknown>; glob_paths: Record<string, unknown>; root: boolean } {
    const show = (p: Permission): Record<string, unknown> => {
      const out: Record<string, unknown> = { capabilities: [...p.capabilities].sort() };
      if (p.minWrappingTtl) out["min_wrapping_ttl"] = p.minWrappingTtl;
      if (p.maxWrappingTtl) out["max_wrapping_ttl"] = p.maxWrappingTtl;
      if (p.allowed) out["allowed_parameters"] = Object.fromEntries(p.allowed);
      if (p.denied) out["denied_parameters"] = Object.fromEntries(p.denied);
      if (p.required.size) out["required_parameters"] = [...p.required];
      return out;
    };
    const table = (patterns: Iterable<Pattern>): Record<string, unknown> => Object.fromEntries([...patterns].map((p) => [p.path, show(p.permission)]));
    return {
      exact_paths: table(this.#rules.exact.values()),
      glob_paths: { ...table(this.#rules.prefixes.values()), ...table(this.#rules.segments.values()) },
      root: this.root,
    };
  }
}

const EVERYTHING: PathRule = {
  path: "", glob: true, segments: false, allowed: undefined, denied: undefined, required: [], minWrappingTtl: 0, maxWrappingTtl: 0, paginationLimit: 0, templated: false,
  capabilities: new Set<Capability>(["create", "read", "update", "delete", "list", "scan", "patch", "sudo"]),
};

function parametersAllowed(permission: Permission, data: Record<string, unknown>): boolean {
  const names = Object.keys(data);
  for (const name of permission.required) if (!Object.hasOwn(data, name)) return false;
  if (names.length === 0) return true;
  const { denied, allowed } = permission;
  if (denied) {
    if (denied.has("*")) return false;
    for (const name of names) {
      const values = denied.get(name.toLowerCase());
      if (values && (values.length === 0 || valueListed(data[name], values, "some"))) return false;
    }
  }
  if (!allowed || allowed.size === 0) return true;
  const others = allowed.has("*");
  if (others && allowed.size === 1) return true;
  for (const name of names) {
    const values = allowed.get(name.toLowerCase());
    if (values === undefined) {
      if (!others) return false;
    } else if (values.length > 0 && !valueListed(data[name], values, "every")) return false;
  }
  return true;
}

function valueListed(value: unknown, rules: readonly unknown[], mode: "some" | "every"): boolean {
  if (rules.some((rule) => sameValue(value, rule))) return true;
  if (!Array.isArray(value) || value.length === 0) return false;
  const listed = (item: unknown): boolean => rules.some((rule) => sameValue(item, rule));
  return mode === "some" ? value.some(listed) : value.every(listed);
}

function sameValue(value: unknown, rule: unknown): boolean {
  if (typeof value === "string" && typeof rule === "string") {
    const start = rule.startsWith("*");
    const end = rule.length > 1 && rule.endsWith("*");
    const core = rule.slice(start ? 1 : 0, end ? -1 : undefined);
    // A lone "*" is no pattern.
    if (rule === "*") return value === rule;
    if (start && end) return value.includes(core);
    if (start) return value.endsWith(core);
    if (end) return value.startsWith(core);
    return value === rule;
  }
  if (typeof rule === "number") return (typeof value === "number" && value === rule) || (isRawNumber(value) && Number(value.rawJSON) === rule);
  if (Array.isArray(value) && Array.isArray(rule)) return value.length === rule.length && value.every((v, i) => sameValue(v, rule[i]));
  if (isObject(value) && isObject(rule)) {
    const keys = Object.keys(value);
    return keys.length === Object.keys(rule).length && keys.every((k) => k in rule && sameValue(value[k], rule[k]));
  }
  return value === rule;
}

export const DEFAULT_POLICY = `
# Allow tokens to look up their own properties
path "auth/token/lookup-self" {
    capabilities = ["read"]
}

# Allow tokens to renew themselves
path "auth/token/renew-self" {
    capabilities = ["update"]
}

# Allow tokens to revoke themselves
path "auth/token/revoke-self" {
    capabilities = ["update"]
}

# Allow a token to look up its own capabilities on a path
path "sys/capabilities-self" {
    capabilities = ["update"]
}

# Allow a token to look up its own entity by id or name
path "identity/entity/id/{{identity.entity.id}}" {
  capabilities = ["read"]
}
path "identity/entity/name/{{identity.entity.name}}" {
  capabilities = ["read"]
}

# Allow a token to look up its resultant ACL from all policies
path "sys/internal/ui/resultant-acl" {
    capabilities = ["read"]
}

# Allow a token to renew a lease with the lease_id in the request body
path "sys/renew" {
    capabilities = ["update"]
}
path "sys/leases/renew" {
    capabilities = ["update"]
}

# Allow looking up lease properties when the lease ID is known
path "sys/leases/lookup" {
    capabilities = ["update"]
}

# Allow a token to manage its own cubbyhole
path "cubbyhole/*" {
    capabilities = ["create", "read", "update", "delete", "list"]
}

# Allow a token to wrap arbitrary values in a response-wrapping token
path "sys/wrapping/wrap" {
    capabilities = ["update"]
}

# Allow a token to look up the creation time and TTL of a wrapping token
path "sys/wrapping/lookup" {
    capabilities = ["update"]
}

# Allow a token to unwrap a response-wrapping token. This avoids client token
# swapping, since a response-wrapping token can do nothing else.
path "sys/wrapping/unwrap" {
    capabilities = ["update"]
}

# Allow general purpose tools
path "sys/tools/hash" {
    capabilities = ["update"]
}
path "sys/tools/hash/*" {
    capabilities = ["update"]
}

# Allow a token to make requests to the authorization endpoint of OIDC providers
path "identity/oidc/provider/+/authorize" {
    capabilities = ["read", "update"]
}
`;
