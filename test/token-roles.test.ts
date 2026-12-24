import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { nameAllowed } from "../src/builtin/logical/pki/names.ts";
import type { Role } from "../src/builtin/logical/pki/roles.ts";
import { effectiveTtl } from "../src/core/leases.ts";
import { LoginKit } from "./login-kit.ts";

const nobody = { displayName: "", identity: undefined };

async function withRole(t: TestContext, role: Record<string, unknown>): Promise<{ kit: LoginKit; make: (body?: Record<string, unknown>) => ReturnType<LoginKit["call"]> }> {
  const kit = await LoginKit.start(t, {});
  await kit.write("auth/token/roles/r", role);
  return { kit, make: (body = {}) => kit.call("update", "auth/token/create/r", body) };
}

test("a role decides whether default comes along", async (t) => {
  const { kit, make } = await withRole(t, {});
  const policies = async (role: Record<string, unknown>, body: Record<string, unknown>): Promise<string> => {
    await kit.write("auth/token/roles/r", { allowed_policies: [], disallowed_policies: [], disallowed_policies_glob: [], token_no_default_policy: false, ...role });
    const { auth, errors } = await make(body);
    return auth ? auth.policies!.join() : errors[0]!;
  };
  assert.equal(await policies({ allowed_policies: ["p"] }, {}), "default,p");
  assert.equal(await policies({ allowed_policies: ["p"], disallowed_policies: ["default"] }, {}), "p");
  assert.equal(await policies({ allowed_policies: ["p"], token_no_default_policy: true }, { policies: ["p"] }), "p");
  assert.equal(await policies({ allowed_policies: ["p", "default"] }, { no_default_policy: true }), "p");
  assert.equal(await policies({ allowed_policies: ["p", "default"], disallowed_policies_glob: ["d*"] }, {}), 'token policy "default" is disallowed by this role');
  assert.match(await policies({ allowed_policies: ["p"], token_no_default_policy: true }, { policies: ["default"] }), /must be subset of the role's allowed policies/);
});

test("batch tokens take no uses and no period from a role", async (t) => {
  const { kit, make } = await withRole(t, { token_type: "default-batch", token_num_uses: 3, token_period: "30m", token_explicit_max_ttl: "20m" });
  const { auth } = await make({ policies: ["default"], ttl: "1h" });
  assert.deepEqual([auth?.tokenType, auth?.ttl], ["batch", 3600]);
  for (let i = 0; i < 4; i++) assert.equal((await kit.read("auth/token/lookup-self", { token: auth!.clientToken! })).data.num_uses, 0);
});

test("a role for batch tokens refuses a period on the next write", async (t) => {
  const { kit } = await withRole(t, { token_type: "default-batch", token_period: "30m" });
  const next = async (body: Record<string, unknown>): Promise<string | undefined> => (await kit.call("update", "auth/token/roles/r", body)).errors[0];
  assert.match((await next({ orphan: true }))!, /when set to generate periodic tokens/);
  assert.equal(await next({ token_type: "default-batch" }), undefined);
  assert.equal(await next({ token_period: 0 }), undefined);
});

test("a token keeps its own last day when its role changes", async (t) => {
  const { kit, make } = await withRole(t, { token_period: "30m" });
  const token = (await make({ explicit_max_ttl: "10m" })).auth!.clientToken!;
  const renewed = await kit.call("update", "auth/token/renew", { token, increment: "2h" });
  assert.ok(renewed.auth!.ttl! <= 600);
  const periodic = (await make({ period: "10m" })).auth!.clientToken!;
  assert.equal((await kit.call("update", "auth/token/renew", { token: periodic })).auth!.ttl, 1800);
});

test("a periodic token ends at its limit, and the answer says so", () => {
  const at = (age: number, period = 1800): ReturnType<typeof effectiveTtl> => effectiveTtl({ ttl: 0, maxTtl: 0, period, explicitMaxTtl: 600, mountDefault: 3600, mountMax: 3600, age });
  assert.deepEqual([at(0).ttl, at(0).warnings.length], [600, 1]);
  assert.deepEqual([at(100).ttl, at(100).warnings.length], [500, 2]);
  assert.match(at(100).warnings[1]!, /^TTL of "10m" exceeded the effective max_ttl of "8m20s"/);
  assert.deepEqual(at(100, 60), { ttl: 60, warnings: [] });
  assert.throws(() => at(600), /past the max TTL/);
});

test("the last use of a token makes, extends and tells nothing", async (t) => {
  const kit = await LoginKit.start(t, {});
  const last = async (path: string, body: Record<string, unknown> = {}): Promise<string | undefined> => {
    const token = (await kit.call("update", "auth/token/create", { policies: ["root"], num_uses: 1, ttl: "1h" })).auth!.clientToken!;
    const answer = await kit.call("update", path, body, { token });
    assert.equal((await kit.call("read", "auth/token/lookup-self", {}, { token })).status, 403);
    return answer.errors[0];
  };
  assert.equal(await last("auth/token/create"), "parent token lookup failed: no parent found");
  assert.equal(await last("auth/token/renew-self"), "token not found");
  assert.match((await last("sys/capabilities-self", { path: "a" }))!, /invalid token/);
  const { auth } = await kit.call("update", "auth/token/create", { policies: ["default"], num_uses: 3 });
  assert.equal((await kit.call("update", "auth/token/renew-self", {}, { token: auth!.clientToken! })).auth!.numUses, 3);
});

test("names of this machine", () => {
  const allows = (name: string, more: Partial<Role> = {}): boolean => nameAllowed({ allow_localhost: true, allow_wildcard_certificates: true, enforce_hostnames: true, allowed_domains: [], ...more } as unknown as Role, nobody, name);
  for (const name of ["localhost", "localdomain", "*.localhost", "me@localhost"]) assert.ok(allows(name), name);
  for (const name of ["x.localhost", "localhost.localdomain", "localhost6", "xlocalhost", "me@*.localhost"]) assert.ok(!allows(name), name);
  assert.ok(allows("y.x.localhost", { allow_subdomains: true }));
  assert.ok(!allows("*.localhost", { allow_wildcard_certificates: false }));
  assert.ok(!allows(`me@${"a".repeat(64)}.test`, { allow_any_name: true }));
});
