import assert from "node:assert/strict";
import { test, type TestContext } from "node:test";
import { createIdentity } from "../src/builtin/identity/index.ts";
import { cubbyholeBackend } from "../src/builtin/logical/cubbyhole.ts";
import { systemBackend } from "../src/builtin/system/index.ts";
import { tokenBackend } from "../src/builtin/token.ts";
import { CREDENTIAL } from "../src/builtin/registry.ts";
import { Core } from "../src/core/core.ts";
import type { IncomingRequest } from "../src/core/types.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import type { StorageOp } from "../src/storage/physical.ts";
import { uuid } from "../src/util/random.ts";
import { LoginKit, type Answer } from "./login-kit.ts";

async function userpass(t: TestContext, users = 1): Promise<LoginKit> {
  const kit = await LoginKit.start(t, { up: "userpass" });
  for (let i = 0; i < users; i++) await kit.write(`auth/up/users/u${i}`, { password: "pw" });
  return kit;
}

const login = (kit: LoginKit, user = "u0"): Promise<Answer> => kit.login(`up/login/${user}`, { password: "pw" });

test("logins at the same moment share one new entity", async (t) => {
  const kit = await userpass(t, 3);
  const answers = await Promise.all(Array.from({ length: 24 }, (_, i) => login(kit, `u${i % 3}`)));
  assert.equal(new Set(answers.map((a) => a.auth!.entityId)).size, 3);
  assert.equal((await kit.call("list", "identity/entity/id")).data.keys.length, 3);
  assert.equal((await kit.read("sys/internal/counters/entities")).data.counters.entities.total, 3);
});

test("everything is there again after a crash", async (t) => {
  const kit = await userpass(t);
  const id = (await login(kit)).auth!.entityId!;
  await kit.write(`identity/entity/id/${id}`, { name: "Joe", policies: "p1", metadata: { a: "b" } });
  const child = (await kit.write("identity/group", { name: "child", member_entity_ids: id, policies: "p2" })).data.id;
  await kit.write("identity/group", { name: "top", member_group_ids: child, policies: "p3" });
  const before = (await kit.read(`identity/entity/id/${id}`)).data;
  await kit.crash();
  assert.deepEqual((await kit.read(`identity/entity/id/${id}`)).data, before);
  const again = await login(kit);
  assert.equal(again.auth!.entityId, id);
  assert.deepEqual([...again.auth!.identityPolicies!].sort(), ["p1", "p2", "p3"]);
});

test("a change that can't be stored did not happen", async (t) => {
  const kit = await userpass(t);
  const id = (await login(kit)).auth!.entityId!;
  const group = (await kit.write("identity/group", { name: "g", policies: "p" })).data.id;
  kit.disk.fail = { when: "before", key: /^/ };
  assert.equal((await kit.call("update", `identity/entity/id/${id}`, { name: "other" })).status, 500);
  assert.equal((await kit.call("update", `identity/group/id/${group}`, { member_entity_ids: id })).status, 500);
  assert.equal((await kit.call("delete", `identity/entity/id/${id}`)).status, 500);
  kit.disk.fail = undefined;
  assert.notEqual((await kit.read(`identity/entity/id/${id}`)).data.name, "other");
  assert.deepEqual((await kit.read(`identity/entity/id/${id}`)).data.group_ids, []);
  await kit.write(`identity/entity/id/${id}`, { name: "other" });
  assert.equal((await kit.read("identity/entity/name/other")).data.id, id);
});

test("rights follow groups at once, and a disabled entity has none", async (t) => {
  const kit = await userpass(t);
  await kit.write("sys/policies/acl/see", { policy: 'path "sys/mounts" { capabilities = ["read"] }' });
  const { clientToken: token, entityId } = (await login(kit)).auth!;
  const look = async (): Promise<number> => (await kit.read("sys/mounts", { token: token! })).status;
  assert.equal(await look(), 403);
  const inner = (await kit.write("identity/group", { name: "inner", member_entity_ids: entityId })).data.id;
  const outer = (await kit.write("identity/group", { name: "outer", member_group_ids: inner, policies: "see" })).data.id;
  assert.equal(await look(), 200);
  await kit.write(`identity/group/id/${outer}`, { member_group_ids: [] });
  assert.equal(await look(), 403);
  await kit.write(`identity/entity/id/${entityId}`, { policies: "see" });
  assert.equal(await look(), 200);
  await kit.write(`identity/entity/id/${entityId}`, { disabled: true });
  assert.equal(await look(), 403);
  assert.equal((await login(kit)).status, 403);
});

test("groups can't be made to contain themselves, also not at the same moment", async (t) => {
  const kit = await userpass(t, 0);
  const ids: string[] = [];
  for (const name of ["a", "b", "c"]) ids.push((await kit.write("identity/group", { name })).data.id);
  const answers = await Promise.all(ids.map((id, i) => kit.call("update", `identity/group/id/${id}`, { member_group_ids: [ids[(i + 1) % 3]] })));
  assert.equal(answers.filter((a) => a.errors.length > 0).length, 1);
});

test("a login service decides who is in external groups", async (t) => {
  const kit = await userpass(t);
  const { accessor } = (await kit.read("sys/auth")).data["up/"];
  for (const name of ["g1", "g2"]) {
    const id = (await kit.write("identity/group", { name, type: "external", policies: name })).data.id;
    await kit.write("identity/group-alias", { name, mount_accessor: accessor, canonical_id: id });
  }
  const mount = kit.core.mounts.byAccessor(accessor)!;
  const enter = async (...groups: string[]): Promise<string[]> => {
    const { entityId } = (await kit.core.identity.login(mount.namespace, mount.record, { name: "u0" }, groups.map((name) => ({ name }))))!;
    return [...(kit.core.identity.policies(entityId).get("root") ?? [])];
  };
  assert.deepEqual(await enter("g1", "g2", "unknown"), ["g1", "g2"]);
  await kit.crash();
  const again = kit.core.mounts.byAccessor(accessor)!;
  const { entityId } = (await kit.core.identity.login(again.namespace, again.record, { name: "u0" }, [{ name: "g2" }]))!;
  assert.deepEqual(kit.core.identity.policies(entityId).get("root"), ["g2"]);
  assert.deepEqual((await kit.read("identity/group/name/g1")).data.member_entity_ids ?? [], []);
});

test("groups take members of other namespaces only when the operator agrees", async (t) => {
  const kit = await userpass(t);
  const id = (await login(kit)).auth!.entityId!;
  await kit.write("sys/namespaces/a");
  const join = (path: string, member: string): Promise<Answer> => kit.call("update", `${path}identity/group`, { name: `g${path.length}`, member_entity_ids: member, policies: "p" });
  assert.match((await join("a/", id)).errors[0]!, /invalid entity ID/);
  Object.assign(kit.core.options, { crossNamespaceIdentity: true });
  const { data } = await join("a/", id);
  const { id: space } = (await kit.read("sys/namespaces/a")).data;
  assert.ok(data.id.endsWith(`.${space}`));
  assert.deepEqual([...kit.core.identity.policies(id)], [[space, ["p"]]]);
  const below = (await kit.write("a/identity/entity", { name: "below" })).data.id;
  assert.deepEqual((await join("", below)).errors, []);
  assert.equal(kit.core.identity.policies(below).size, 0, "no rights above the own namespace");
});

test("many entities stay fast", async (t) => {
  let writes = 0;
  const disk = new class extends MemoryStorage {
    override commit(ops: readonly StorageOp[]): Promise<void> {
      writes += ops.length;
      return super.commit(ops);
    }
  }();
  const boot = (): Core => new Core({ physical: disk, logical: new Map(), credential: CREDENTIAL, databasePlugins: [], internal: { system: systemBackend, token: tokenBackend, cubbyhole: cubbyholeBackend }, identity: createIdentity });
  let core = boot();
  const { keys, rootToken } = await core.initialize({ shares: 1, threshold: 1 });
  await core.submitShare(Buffer.from(keys[0]!));
  const call = (operation: IncomingRequest["operation"], path: string, data: Record<string, unknown> = {}): ReturnType<Core["handle"]> => core.handle({ id: uuid(), operation, path, namespace: "", token: rootToken, data, headers: {}, connection: undefined });
  await call("update", "sys/auth/up", { type: "userpass" });
  const mount = core.mounts.byAccessor(((await call("read", "sys/auth")).response!.data!["up/"] as { accessor: string }).accessor)!;
  const enter = (name: string): ReturnType<typeof core.identity.login> => core.identity.login(mount.namespace, mount.record, { name }, []);
  const count = 20_000;
  for (let i = 0; i < count; i += 1000) await Promise.all(Array.from({ length: 1000 }, (_, j) => enter(`user-${i + j}`)));

  writes = 0;
  let start = performance.now();
  for (let i = 0; i < 20_000; i++) await enter(`user-${i}`);
  const known = performance.now() - start;
  assert.equal(writes, 0, "a known entity costs no write");
  assert.ok(known < 5_000, `20,000 known logins took ${known} ms`);
  await call("update", "identity/group", { name: "one", member_entity_ids: [(await enter("user-7"))!.entityId] });
  assert.ok(writes < 5, `${writes} writes for one group`);

  await core.close();
  core = boot();
  start = performance.now();
  await core.submitShare(Buffer.from(keys[0]!));
  const load = performance.now() - start;
  assert.equal(core.identity.count("root"), count);
  assert.ok(load < 20_000, `loading took ${load} ms`);
  t.diagnostic(`known logins ${Math.round(known / 20)} µs each, start with ${count} entities ${Math.round(load)} ms`);
  await core.close();
});
