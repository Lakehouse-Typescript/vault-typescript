import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { LoginKit, type Answer, type CallOptions } from "./login-kit.ts";

async function started(t: TestContext, role: Record<string, unknown> = {}): Promise<{ kit: LoginKit; roleId: string; secret: (data?: Record<string, unknown>) => Promise<string>; login: (secretId: string, options?: CallOptions) => Promise<Answer> }> {
  const kit = await LoginKit.start(t, { approle: "approle" });
  await kit.write("auth/approle/role/app", { token_policies: "x", ...role });
  const roleId = (await kit.read("auth/approle/role/app/role-id")).data.role_id as string;
  return {
    kit, roleId, secret: async (data = {}) => (await kit.write("auth/approle/role/app/secret-id", data)).data.secret_id as string,
    login: (secretId, options) => kit.login("approle/login", { role_id: roleId, secret_id: secretId }, options),
  };
}

const good = (answers: readonly Answer[]): number => answers.filter((answer) => answer.auth).length;

test("a secret ID with three uses lets exactly three of many parallel logins in", async (t) => {
  const { kit, secret, login } = await started(t);
  const id = await secret({ num_uses: 3, metadata: '{"team":"red"}' });
  const answers = await Promise.all(Array.from({ length: 25 }, () => login(id, { address: "127.0.0.1" })));
  assert.equal(good(answers), 3);
  assert.deepEqual(answers.find((answer) => answer.auth)!.auth!.metadata, { role_name: "app", team: "red" });
  assert.equal((await kit.call("list", "auth/approle/role/app/secret-id")).status, 404);
  assert.ok(!kit.log.join("\n").includes(id));
});

test("a use is gone even if the server dies right after storing it", async (t) => {
  const { kit, secret, login } = await started(t);
  const id = await secret({ num_uses: 1 });
  kit.disk.fail = { when: "after", key: /secret-id\// };
  assert.equal(good([await login(id)]), 0);
  await kit.crash();
  assert.equal(good([await login(id)]), 0);

  const other = await secret({ num_uses: 1 });
  kit.disk.fail = { when: "before", key: /secret-id\// };
  assert.equal(good([await login(other)]), 0);
  await kit.crash();
  assert.equal(good([await login(other)]), 1);
});

test("secret IDs end on time and the clean-up removes them", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const { kit, secret, login } = await started(t, { secret_id_ttl: 60 });
  const id = await secret();
  await kit.write("auth/approle/role/app", { secret_id_ttl: 0 });
  const lasting = await secret();
  assert.equal(good([await login(id)]), 1);
  t.mock.timers.tick(61_000);
  assert.equal(good([await login(id)]), 0);
  assert.equal(good([await login(lasting)]), 1);
  assert.equal((await kit.write("auth/approle/tidy/secret-id")).status, 202);
  for (let i = 0; i < 200 && (await kit.call("list", "auth/approle/role/app/secret-id")).data.keys.length > 1; i++) await new Promise((resolve) => setTimeout(resolve, 5));
  assert.equal((await kit.call("list", "auth/approle/role/app/secret-id")).data.keys.length, 1);
  assert.equal(good([await login(lasting)]), 1);
});

test("a clean-up does not touch roles and secret IDs made while it runs", async (t) => {
  const { kit, secret, login } = await started(t);
  for (let i = 0; i < 20; i++) await secret();
  const made = await Promise.all(Array.from({ length: 12 }, async (_, i) => {
    if (i % 3 === 0) await kit.call("update", "auth/approle/tidy/secret-id");
    await kit.write(`auth/approle/role/r${i}`, { role_id: `id-${i}` });
    return (await kit.write(`auth/approle/role/r${i}/secret-id`)).data.secret_id as string;
  }));
  await new Promise((resolve) => setTimeout(resolve, 50));
  const answers = await Promise.all(made.map((secretId, i) => kit.login("approle/login", { role_id: `id-${i}`, secret_id: secretId })));
  assert.equal(good(answers), 12);
  assert.equal(good([await login(await secret())]), 1);
});

test("a deleted role takes its secret IDs along, a new one of the same name does not get them back", async (t) => {
  const { kit, roleId, secret, login } = await started(t);
  const id = await secret();
  await kit.call("delete", "auth/approle/role/app");
  await kit.write("auth/approle/role/app", { role_id: roleId });
  assert.equal(good([await login(id)]), 0);
  assert.equal((await kit.call("list", "auth/approle/role/app/secret-id")).status, 404);
});

test("role IDs stay unique when two roles want the same at the same time", async (t) => {
  const { kit } = await started(t);
  const answers = await Promise.all(Array.from({ length: 6 }, (_, i) => kit.call("update", `auth/approle/role/r${i}`, { role_id: "same" })));
  assert.equal(answers.filter((answer) => answer.errors.length === 0).length, 1);
  const names = (await kit.call("list", "auth/approle/role")).data.keys as string[];
  assert.equal(names.length, 2);
  await kit.write(`auth/approle/role/${names.find((name) => name !== "app")!}/role-id`, { role_id: "changed" });
  assert.equal((await kit.call("update", "auth/approle/role/late", { role_id: "same" })).errors.length, 0);
});

test("networks limit secret IDs and tokens", async (t) => {
  const { secret, login } = await started(t, { secret_id_bound_cidrs: "10.0.0.0/8,2001:db8::/32", token_bound_cidrs: "10.1.0.0/16" });
  const id = await secret({ cidr_list: "10.1.0.0/16", token_bound_cidrs: "10.1.2.0/24" });
  assert.equal(good([await login(id, { address: "10.2.0.1" })]), 0);
  const { auth } = await login(id, { address: "10.1.2.3" });
  assert.deepEqual(auth?.boundCidrs, ["10.1.2.0/24"]);
  await assert.rejects(secret({ cidr_list: "11.0.0.0/8" }), /subset/);
});

test("hostile values are refused without harm", async (t) => {
  const { kit, roleId, secret, login } = await started(t);
  const id = await secret();
  const answers = [
    await login(""), await login("../../x"), await login("x".repeat(100_000)), await login(`${id} `), await login("__proto__"), await kit.login("approle/login", { role_id: "../role/app", secret_id: id }),
    await kit.login("approle/login", { role_id: `${roleId}/`, secret_id: id }),
  ];
  assert.ok((await kit.login("approle/login", { role_id: ["a"], secret_id: { b: 1 } })).errors.length > 0);
  assert.ok(answers.every((answer) => answer.status === 400), JSON.stringify(answers.map((answer) => answer.status)));
  assert.equal((await kit.call("update", "auth/approle/role/app/secret-id-accessor/lookup", { secret_id_accessor: "../secret-id/x" })).status, 404);
  for (const metadata of ["[1]", '{"a":1}', "=x", "a"]) assert.equal((await kit.call("update", "auth/approle/role/app/secret-id", { metadata })).status, 400, metadata);
  assert.equal(good([await login(id)]), 1);
});
