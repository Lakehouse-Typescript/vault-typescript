// Random policies on two servers: the capabilities of random paths and random writes with parameters must be the same.
// Usage: node test/compat/random/policies.ts <reference-url> <our-url> [rounds] [seed]
import { isDeepStrictEqual } from "node:util";
import { random } from "./random.ts";

const [reference = "", ours = "", rounds = "60", seedText] = process.argv.slice(2);
const { seed, pick, chance, int, some } = random(seedText);
const words = ["a", "b", "ab", "a-b", "x", "foo", "fo"];
const capabilities = ["create", "read", "update", "delete", "list", "sudo", "patch", "deny"];
const values = ['"1"', "false", '"foo"', '"f*"', '"*oo"', "true", '"a,b"', '""', '"*"'];

const pathOf = (pattern: boolean): string => {
  const parts = Array.from({ length: int(1, 4) }, () => (pattern && chance(0.3) ? "+" : pick(words)));
  let path = `${pattern && chance(0.15) ? pick([...mounts, "+", "kv-a-b/+", "+/x"]) : "kv"}/${parts.join("/")}`;
  if (chance(0.15)) path += "/";
  if (pattern && chance(0.4)) path = `${chance(0.3) ? path : path.slice(0, int(3, path.length))}*`;
  return path;
};
const parameters = (): string => `{ ${some(["p", "q", "*"], 1).map((name) => `"${name}" = [${some(values, 0).slice(0, 3).join(", ")}]`).join("\n")} }`;
const rule = (path: string): string => [
  `path "${path}" {`, `capabilities = [${some(capabilities, 1).filter((c) => c !== "deny" || chance(0.4)).map((c) => `"${c}"`).join(", ")}]`,
  chance(0.25) ? `allowed_parameters = ${parameters()}` : "", chance(0.2) ? `denied_parameters = ${parameters()}` : "", chance(0.1) ? `required_parameters = [${some(['"p"', '"q"'], 1).join(", ")}]` : "", "}",
].filter(Boolean).join("\n");

async function call(url: string, token: string, method: string, path: string, body?: unknown): Promise<{ status: number; body: any }> {
  const response = await fetch(`${url}/v1/${path}`, { method, headers: { "X-Vault-Token": token, ...(method === "PATCH" ? { "Content-Type": "application/merge-patch+json" } : {}) }, ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
  const text = await response.text();
  return { status: response.status, body: text === "" ? undefined : JSON.parse(text) };
}

let checks = 0;
let different = 0;
const report = (what: string, a: unknown, b: unknown, policies: string[]): void => {
  if (++different <= 5) console.log(`${what}\n  reference ${JSON.stringify(a)}\n  ours      ${JSON.stringify(b)}\n${policies.join("\n---\n")}\n`);
};
const mounts = ["kv", "kv-a", "k", "kv-a-b/x", "kv-a-b/foo/b", "other"];
for (const url of [reference, ours]) for (const mount of mounts) await call(url, "root", "POST", `sys/mounts/${mount}`, { type: "kv" });
for (let round = 0; round < Number(rounds); round++) {
  const shared = Array.from({ length: 4 }, () => pathOf(true));
  const policies = Array.from({ length: int(1, 4) }, () => Array.from({ length: int(1, 6) }, () => rule(chance(0.4) ? pick(shared) : pathOf(true))).join("\n"));
  const paths = [...new Set([...Array.from({ length: 40 }, () => pathOf(false)), ...shared.map((p) => p.replace(/\*$/, "").replace(/\+/g, "x"))])];
  const writes = Array.from({ length: 12 }, () => ({
    method: pick(["POST", "POST", "POST", "GET", "LIST", "DELETE"]), path: pick(paths).replace(/\/$/, ""),
    body: Object.fromEntries(some(["p", "q", "P", "r"], 0).map((name) => [name, pick(["1", 1, "foo", "f", "xoo", true, "a,b", "", ["a", "b"], null])])),
  }));
  const [first, second] = await Promise.all([reference, ours].map(async (url) => {
    const saved = await Promise.all(policies.map((policy, i) => call(url, "root", "PUT", `sys/policies/acl/${round}-${i}`, { policy })));
    const token = (await call(url, "root", "POST", "auth/token/create", { policies: policies.map((_, i) => `${round}-${i}`), ttl: "10m" })).body.auth.client_token as string;
    const rights = (await call(url, "root", "POST", "sys/capabilities", { token, paths })).body.data as Record<string, string[]>;
    const answers: number[] = [];
    for (const { method, path, body } of writes) answers.push((await call(url, token, method, path, method === "POST" ? body : undefined)).status);
    const seen = Object.keys((await call(url, token, "GET", "sys/internal/ui/mounts")).body.data.secret).filter((m) => m !== "agent-registry/").sort();
    return { rights, answers, seen, saved: saved.map((r) => [r.status, r.body?.errors]) };
  }));
  if (!isDeepStrictEqual(first!.saved, second!.saved)) report("saving the policies", first!.saved, second!.saved, policies);
  if (!isDeepStrictEqual(first!.seen, second!.seen)) report("mounts in sys/internal/ui/mounts", first!.seen, second!.seen, policies);
  for (const path of paths) {
    checks++;
    if (!isDeepStrictEqual([...(first!.rights[path] ?? [])].sort(), [...(second!.rights[path] ?? [])].sort())) report(`capabilities on ${path}`, first!.rights[path], second!.rights[path], policies);
  }
  writes.forEach((write, i) => {
    checks++;
    const same = (first!.answers[i] === 403) === (second!.answers[i] === 403);
    if (!same) report(`${write.method} ${write.path} ${JSON.stringify(write.body)}`, first!.answers[i], second!.answers[i], policies);
  });
}
console.log(`seed ${seed}: ${checks} checks, ${different} different`);
process.exitCode = different > 0 ? 1 : 0;
