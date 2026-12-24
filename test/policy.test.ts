import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { generatePassword, parsePasswordPolicy } from "../src/core/passwords.ts";
import { Acl, parsePolicy, type AclCheck } from "../src/core/policy.ts";
import { LoginKit } from "./login-kit.ts";

/** Decisions recorded from real Vault 2.2.3 for random policies. */
interface Decisions {
  paths: { rules: [path: string, capabilities: string[]][]; paths: Record<string, [capabilities: string[], list: boolean, read: boolean, remove: boolean]> }[];
  parameters: { allowed?: [string, string[]][]; denied?: [string, string[]][]; required?: string[]; tries: [method: string, body: Record<string, unknown>, allowed: boolean][] }[];
}
const decisions = JSON.parse(readFileSync(new URL("./fixtures/acl-decisions.json", import.meta.url), "utf8")) as Decisions;
const acl = (text: string): Acl => new Acl([{ policy: parsePolicy("test", text), namespacePath: "" }]);

test("random rules decide like real Vault", () => {
  for (const { rules, paths } of decisions.paths) {
    const policy = rules.map(([path, capabilities]) => `path "${path}" { capabilities = ${JSON.stringify(capabilities)} }`).join("\n");
    const rights = acl(policy);
    const allowed = (operation: AclCheck["operation"], path: string): boolean => rights.check({ operation, path }).allowed;
    for (const [path, [capabilities, list, read, remove]] of Object.entries(paths)) {
      assert.deepEqual(rights.capabilities(path), [...capabilities].sort(), `${path}\n${policy}`);
      assert.deepEqual([allowed("list", path.endsWith("/") ? path : `${path}/`), allowed("read", path), allowed("delete", path)], [list, read, remove], `${path}\n${policy}`);
    }
  }
});

test("random parameter rules decide like real Vault", () => {
  const block = (name: string, rules: [string, string[]][] | undefined): string => (rules ? `${name} = {\n${rules.map(([key, values]) => `"${key}" = [${values.join(", ")}]`).join("\n")}\n}` : "");
  const operations: Record<string, AclCheck["operation"]> = { POST: "update", PUT: "update", GET: "read", DELETE: "delete", LIST: "list", PATCH: "patch" };
  for (const { allowed, denied, required, tries } of decisions.parameters) {
    const policy = ['path "kv/x" {', 'capabilities = ["read", "update", "delete", "list", "patch"]', block("allowed_parameters", allowed), block("denied_parameters", denied), required ? `required_parameters = ${JSON.stringify(required)}` : "", "}"].join("\n");
    const rights = acl(policy);
    for (const [method, body, wanted] of tries) {
      const data = operations[method] === "update" || operations[method] === "patch" ? body : {};
      assert.equal(rights.check({ operation: operations[method]!, path: "kv/x", data }).allowed, wanted, `${method} ${JSON.stringify(body)}\n${policy}`);
    }
  }
});

test("numbers in a policy match numbers in a request", () => {
  const rights = acl('path "kv/x" { capabilities = ["update"] denied_parameters = { "size" = [3] } }');
  assert.equal(rights.check({ operation: "update", path: "kv/x", data: { size: 3 } }).allowed, false);
  assert.equal(rights.check({ operation: "update", path: "kv/x", data: { size: 4 } }).allowed, true);
});

test("a policy that can't be read says where", () => {
  assert.throws(() => parsePolicy("p", 'path "a/+*" { capabilities = ["read"] }'), /invalid use of wildcards/);
  assert.throws(() => parsePolicy("p", 'path "a" { capabilities = ["fly"] }'), /path "a": invalid capability "fly"/);
  assert.throws(() => parsePolicy("p", 'paths "a" {}'), /invalid key "paths" on line 1/);
});

test("a policy whose name looks like two others gives the rights of neither", async (t) => {
  const kit = await LoginKit.start(t, {});
  await kit.write("sys/policies/acl/admin", { policy: 'path "sys/policies/acl/*" { capabilities = ["read"] }' });
  await kit.write("sys/policies/acl/dev", { policy: 'path "x" { capabilities = ["read"] }' });
  const make = async (...policies: string[]): Promise<string> => (await kit.write("auth/token/create", { policies, no_default_policy: true })).auth!.clientToken!;
  const [both, odd] = [await make("admin", "dev"), await make("admin,dev")];
  const reads = async (token: string): Promise<number> => (await kit.read("sys/policies/acl/admin", { token })).status;
  assert.deepEqual([await reads(both), await reads(odd), await reads(both)], [200, 403, 200]);
});

test("a password policy has room for 255 characters", () => {
  const letters = (count: number): string => Array.from({ length: count }, (_, i) => String.fromCodePoint(0x4e00 + i)).join("");
  const policy = (charset: string): string => `length = 20\nrule "charset" { charset = "${charset}" }`;
  assert.equal([...generatePassword(parsePasswordPolicy(policy(letters(255))))].length, 20);
  assert.throws(() => parsePasswordPolicy(policy(letters(256))), /limited to 255 characters/);
  // Characters beyond the first 65,536 stay whole.
  assert.match(generatePassword(parsePasswordPolicy(policy("😀😁"))), /^[😀😁]{20}$/u);
});
