import { randomFrom } from "../util/random.ts";
import { LogicalError, badRequest, multiError } from "../util/errors.ts";
import { HclError, hclBlocks, parseHcl, type HclValue } from "../util/hcl.ts";

export interface PasswordPolicy {
  length: number;
  rules: { charset: string; minChars: number }[];
}

const MIN_LENGTH = 4;
const MAX_LENGTH = 100;
const MAX_CHARSET = 255;

const alphabetOf = (rules: PasswordPolicy["rules"]): string => [...new Set(rules.map((r) => r.charset).join(""))].join("");

function invalid(reason: string): LogicalError {
  return badRequest(multiError(`invalid password policy: ${reason}`));
}

export function parsePasswordPolicy(text: string): PasswordPolicy {
  let root;
  try {
    root = parseHcl(text);
  } catch (error) {
    if (error instanceof HclError) throw invalid(`unable to decode: ${error.message}`);
    throw error;
  }
  let length = 0;
  for (const item of root.items) if (item.keys[0]!.text.toLowerCase() === "length") length = whole("length", item.value, "failed to decode configuration");
  const rules = hclBlocks(root, "rule", true).map((block) => {
    if (block.label !== "charset") throw invalid(`unable to parse rules: unable to parse rule ${block.label}: unrecognized rule type ${block.label}`);
    const rule = { charset: "", minChars: 0 };
    const where = "unable to parse rules: unable to parse rule charset: failed to parse charset restriction";
    for (const { keys, value } of block.body.kind === "object" ? block.body.items : []) {
      const name = keys.length === 1 ? keys[0]!.text.toLowerCase() : "";
      if (name === "min-chars") rule.minChars = Math.max(0, whole("min-chars", value, where));
      if (name !== "charset") continue;
      if (value.kind !== "string") throw invalid(`${where}: 1 error(s) decoding:\n\n* 'charset': source data must be an array or slice, got ${kindOf(value)}`);
      rule.charset = [...new Set(value.value)].sort().join("");
    }
    return rule;
  });
  const least = rules.reduce((sum, r) => sum + r.minChars, 0);
  const problems: string[] = [];
  if (length < 1) problems.push("length must be > 0");
  if (rules.every((r) => r.charset === "")) problems.push("no charset specified");
  else if (length > 0 && least > length) problems.push(`specified rules require at least ${least} characters but ${length} is specified`);
  if (Array.from(alphabetOf(rules)).length > MAX_CHARSET) problems.push(`charset is too long: limited to ${MAX_CHARSET} characters`);
  if (rules.some((r) => /\p{C}/u.test(r.charset))) problems.push("non-printable character in charset");
  if (problems.length > 0) throw invalid(multiError(...problems));
  if (length < MIN_LENGTH || length > MAX_LENGTH) throw badRequest(multiError(`passwords must be between ${MIN_LENGTH} and ${MAX_LENGTH} characters`));
  return { length, rules };
}

function kindOf(value: HclValue): string {
  return { string: "string", number: "int", bool: "bool", list: "[]interface {}", object: "[]map[string]interface {}" }[value.kind];
}

function whole(name: string, value: HclValue, where: string): number {
  if (value.kind === "number") return Math.trunc(value.value);
  const shown = value.kind === "list" ? `[${value.items.map((item) => ("value" in item ? String(item.value) : "")).join(" ")}]` : "value" in value ? String(value.value) : "";
  throw invalid(`${where}: 1 error(s) decoding:\n\n* '${name}' expected type 'int', got unconvertible type '${kindOf(value)}', value: '${shown}'`);
}

/** Draws from all characters together and tries again until every rule has its minimum, which keeps the result uniform. */
export function generatePassword(policy: PasswordPolicy): string {
  const alphabet = alphabetOf(policy.rules);
  for (let attempt = 0; attempt < 10_000; attempt++) {
    const password = randomFrom(alphabet, policy.length);
    const good = policy.rules.every((rule) => {
      let count = 0;
      for (const char of password) if (rule.charset.includes(char)) count++;
      return count >= rule.minChars;
    });
    if (good) return password;
  }
  throw badRequest("unable to generate a password that meets the policy; its rules are too tight for its length");
}

/** Used when an engine has no password policy: 20 characters with a mix that most systems accept. */
export const DEFAULT_PASSWORD_POLICY: PasswordPolicy = {
  length: 20,
  rules: [
    { charset: "abcdefghijklmnopqrstuvwxyz", minChars: 1 },
    { charset: "ABCDEFGHIJKLMNOPQRSTUVWXYZ", minChars: 1 },
    { charset: "0123456789", minChars: 1 },
    { charset: "-", minChars: 1 },
  ],
};
