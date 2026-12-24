import assert from "node:assert/strict";
import { test } from "node:test";
import { bcryptHash } from "../src/crypto/bcrypt.ts";
import { LoginKit } from "./login-kit.ts";

test("people log in, renew, and lose the token's renewal with changed policies", async (t) => {
  const kit = await LoginKit.start(t, { userpass: "userpass" });
  await kit.write("auth/userpass/users/Anna.B-c", { password: "pw", token_policies: "B,a", token_ttl: 60, token_max_ttl: 120 });
  const { auth } = await kit.login("userpass/login/anna.b-C", { password: "pw" });
  assert.deepEqual(auth?.tokenPolicies, ["a", "b", "default"]);
  assert.deepEqual(auth?.metadata, { username: "anna.b-c" });
  assert.equal(auth?.ttl, 60);
  const token = auth!.clientToken!;
  assert.equal((await kit.read("auth/token/lookup-self", { token })).data.display_name, "userpass-anna.b-c");
  assert.equal((await kit.call("update", "auth/token/renew-self", {}, { token })).status, 200);
  await kit.write("auth/userpass/users/anna.b-c/policies", { policies: "other" });
  assert.match((await kit.call("update", "auth/token/renew-self", {}, { token })).errors[0]!, /policies have changed/);
  assert.equal((await kit.read("auth/userpass/users/anna.b-c")).data.password_hash, undefined);
});

test("wrong passwords and unknown names look the same and take as long", async (t) => {
  const kit = await LoginKit.start(t, { userpass: "userpass" });
  await kit.write("auth/userpass/users/anna", { password: "right" });
  const time = async (name: string): Promise<number> => {
    const from = performance.now();
    const answer = await kit.login(`userpass/login/${name}`, { password: "wrong" }, { address: "127.0.0.9" });
    assert.deepEqual([answer.status, answer.errors], [400, ["invalid username or password"]]);
    return performance.now() - from;
  };
  const known: number[] = [];
  const unknown: number[] = [];
  for (let i = 0; i < 4; i++) {
    known.push(await time("anna"));
    unknown.push(await time(`nobody${i}`));
  }
  const [a, b] = [Math.min(...known), Math.min(...unknown)];
  assert.ok(a > 5 && b > a / 3 && a > b / 3, `known ${a} ms, unknown ${b} ms`);
});

test("too many wrong passwords lock a name for a while", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.now() });
  const kit = await LoginKit.start(t, { userpass: "userpass" });
  await kit.write("auth/userpass/users/anna", { password: "right" });
  const attempts = await Promise.all(Array.from({ length: 5 }, () => kit.login("userpass/login/anna", { password: "wrong" })));
  assert.ok(attempts.every((answer) => answer.status !== 200));
  assert.equal((await kit.login("userpass/login/ANNA", { password: "right" })).status, 403);
  t.mock.timers.tick(16 * 60_000);
  assert.equal((await kit.login("userpass/login/anna", { password: "right" })).status, 200);
});

test("changes of one user at the same time all survive", async (t) => {
  const kit = await LoginKit.start(t, { userpass: "userpass" });
  await kit.write("auth/userpass/users/anna", { password: "pw" });
  await Promise.all([
    kit.write("auth/userpass/users/anna", { token_ttl: 11 }), kit.write("auth/userpass/users/anna", { token_num_uses: 7 }), kit.write("auth/userpass/users/anna/policies", { token_policies: "x" }),
    kit.write("auth/userpass/users/anna/password", { password: "new" }), kit.write("auth/userpass/users/anna", { token_bound_cidrs: "127.0.0.0/8" }),
  ]);
  const { data } = await kit.read("auth/userpass/users/anna");
  assert.deepEqual([data.token_ttl, data.token_num_uses, data.token_policies, data.token_bound_cidrs], [11, 7, ["x"], ["127.0.0.0/8"]]);
  assert.equal((await kit.login("userpass/login/anna", { password: "new" })).status, 200);
  assert.equal((await kit.login("userpass/login/anna", { password: "new" }, { address: "10.0.0.1" })).status, 403);
});

test("bad input is refused and leaves the user alone", async (t) => {
  const kit = await LoginKit.start(t, { userpass: "userpass" });
  await kit.write("auth/userpass/users/anna", { password: "pw" });
  const bad: Record<string, unknown>[] = [
    { password: "x".repeat(73) }, { password: "a", password_hash: "b" }, { password_hash: "short" }, { password_hash: (await bcryptHash("pw", 4)).replace("$04$", "$31$") }, { token_bound_cidrs: "nonsense" }, { token_type: "odd" }, { token_ttl: 9, token_max_ttl: 8 },
  ];
  for (const data of bad) assert.ok((await kit.call("update", "auth/userpass/users/anna", data)).errors.length > 0, JSON.stringify(data).slice(0, 60));
  assert.equal((await kit.login("userpass/login/anna", { password: "pw" })).status, 200);
  for (const name of ["__proto__", "constructor", "toString"]) assert.equal((await kit.login(`userpass/login/${name}`, { password: "pw" })).status, 400, name);
  await kit.write("auth/userpass/users/hashed", { password_hash: await bcryptHash("pw", 4) });
  assert.equal((await kit.login("userpass/login/hashed", { password: "pw" })).status, 200);
  assert.ok(!kit.log.join("\n").includes("pw"));
});

test("a password change that never reached the disk does not count", async (t) => {
  const kit = await LoginKit.start(t, { userpass: "userpass" });
  await kit.write("auth/userpass/users/anna", { password: "old" });
  kit.disk.fail = { when: "before", key: /user\/anna$/ };
  assert.equal((await kit.call("update", "auth/userpass/users/anna/password", { password: "new" })).status, 500);
  await kit.crash();
  assert.equal((await kit.login("userpass/login/anna", { password: "new" })).status, 400);
  assert.equal((await kit.login("userpass/login/anna", { password: "old" })).status, 200);
});

test("a renewal without a wish keeps the life a token has, not the longest one possible", async (t) => {
  const kit = await LoginKit.start(t, { userpass: "userpass" });
  const { auth } = await kit.write("auth/token/create", { ttl: "1h", policies: "default" });
  const renew = async (body: Record<string, unknown> = {}): Promise<number | undefined> => (await kit.write("auth/token/renew", { token: auth!.clientToken!, ...body })).auth?.ttl;
  assert.equal(await renew(), 3600);
  assert.equal(await renew({ increment: "30m" }), 1800);
  assert.equal(await renew(), 1800);
  await kit.write("auth/token/revoke", { token: auth!.clientToken! });
  assert.equal((await kit.call("update", "auth/token/renew", { token: auth!.clientToken! })).auth, undefined);
});
