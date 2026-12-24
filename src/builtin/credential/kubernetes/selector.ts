import { badRequest } from "../../../util/errors.ts";
import { isScalar, parseYaml, scalarText, type Yaml } from "./yaml.ts";
import { quote } from "../../../util/quote.ts";

/** Labels a namespace has to have. */
export type Selector = ReadonlyMap<string, string>;

const NAME = "([A-Za-z0-9][-A-Za-z0-9_.]*)?[A-Za-z0-9]";
const DOMAIN = "[a-z0-9]([-a-z0-9]*[a-z0-9])?(\\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*";
const NAME_RULE = `must consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyName',  or 'my.name',  or '123-abc', regex used for validation is '${NAME}')`;
const VALUE_RULE = `a valid label must be an empty string or consist of alphanumeric characters, '-', '_' or '.', and must start and end with an alphanumeric character (e.g. 'MyValue',  or 'my_value',  or '12345', regex used for validation is '(${NAME})?')`;
const DOMAIN_RULE = `prefix part a lowercase RFC 1123 subdomain must consist of lower case alphanumeric characters, '-' or '.', and must start and end with an alphanumeric character (e.g. 'example.com', regex used for validation is '${DOMAIN}')`;

const isName = (text: string): boolean => /^[A-Za-z0-9](?:[-A-Za-z0-9_.]*)$/.test(text) && /[A-Za-z0-9]$/.test(text);
const isDomain = (text: string): boolean => text.split(".").every((part) => /^[a-z0-9][-a-z0-9]*$/.test(part) && !part.endsWith("-"));

function keyProblems(key: string): string[] {
  const parts = key.split("/");
  if (parts.length > 2) return [`a valid label key ${NAME_RULE} with an optional DNS subdomain prefix and '/' (e.g. 'example.com/MyName')`];
  const name = parts.at(-1)!;
  const problems: string[] = [];
  if (parts.length === 2) {
    const prefix = parts[0]!;
    if (prefix === "") problems.push("prefix part must be non-empty");
    else {
      if (Buffer.byteLength(prefix) > 253) problems.push("prefix part must be no more than 253 bytes");
      if (!isDomain(prefix)) problems.push(DOMAIN_RULE);
    }
  }
  if (name === "") problems.push("name part must be non-empty");
  else if (Buffer.byteLength(name) > 63) problems.push("name part must be no more than 63 bytes");
  if (!isName(name)) problems.push(`name part ${NAME_RULE}`);
  return problems;
}

function valueProblems(value: string): string[] {
  const problems: string[] = [];
  if (Buffer.byteLength(value) > 63) problems.push("must be no more than 63 bytes");
  if (value !== "" && !isName(value)) problems.push(VALUE_RULE);
  return problems;
}

/** Reads a selector from JSON or YAML. Only labels can be asked for, no expressions. */
export function readSelector(text: string): Selector {
  const wrong = badRequest('invalid "bound_service_account_namespace_selector" configured');
  let document: Yaml;
  try {
    document = parseYaml(text);
  } catch {
    throw wrong;
  }
  if (document === null) return new Map();
  if (!(document instanceof Map)) throw wrong;
  let labels: Yaml = null;
  for (const [name, value] of document) {
    if (name.toLowerCase() === "matchexpressions" && value !== null) throw wrong;
    if (name.toLowerCase() === "matchlabels" && (name === "matchLabels" || !document.has("matchLabels"))) labels = value;
  }
  if (labels === null) return new Map();
  if (!(labels instanceof Map)) throw wrong;
  return new Map(Array.from(labels, ([name, value]) => {
    if (!isScalar(value)) throw wrong;
    return [name, scalarText(value)];
  }));
}

/** Why no namespace can ever have these labels. Undefined when they are fine. */
export function selectorProblem(selector: Selector): string | undefined {
  for (const [name, value] of [...selector].sort(([a], [b]) => (a < b ? -1 : 1))) {
    const key = keyProblems(name);
    if (key.length > 0) return `key: Invalid value: ${quote(name)}: ${key.join("; ")}`;
    const problems = valueProblems(value);
    if (problems.length > 0) return `values[0][${name}]: Invalid value: ${quote(value)}: ${problems.join("; ")}`;
  }
  return undefined;
}

/** Whether labels meet a selector. One without labels fits everything. */
export const selects = (selector: Selector, labels: Readonly<Record<string, unknown>>): boolean => [...selector].every(([name, value]) => Object.hasOwn(labels, name) && labels[name] === value);
