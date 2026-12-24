import assert from "node:assert/strict";
import { afterEach, beforeEach, describe, test } from "node:test";
import { databaseBackend } from "../src/builtin/logical/database.ts";
import { FakeRedis, until } from "./database-kit.ts";
import { MountKit } from "./mount-kit.ts";

let redis: FakeRedis;
let kit: MountKit;

const config = (more: Record<string, unknown> = {}): Record<string, unknown> => ({ plugin_name: "redis-database-plugin", host: "127.0.0.1", port: redis.port, username: "root", password: "rootpw", allowed_roles: "*", ...more });

beforeEach(async () => {
  redis = await FakeRedis.start();
  kit = await MountKit.start(databaseBackend);
});

afterEach(async () => {
  await kit.stop();
  await redis.close();
});

const rootPassword = async (): Promise<string> => {
  // The engine never shows it, so the server has to tell whether it still gets in.
  const answer = await kit.call("read", "creds/r");
  return String(answer.data!["username"]);
};

describe("connections", () => {
  test("a wrong setting is refused before anything is stored, and no password shows up in the error", async () => {
    await assert.rejects(kit.write("config/db", config({ password: "sesame-9" })), (error: Error) => /WRONGPASS/.test(error.message) && !error.message.includes("sesame-9"));
    assert.deepEqual(await kit.stored(), []);
    await assert.rejects(kit.write("config/db", config({ plugin_name: "nothing" })), /plugin not found in the catalog: nothing/);
  });

  test("a read hides the password, and an update keeps what was not sent", async () => {
    await kit.write("config/db", config());
    await kit.write("config/db", { allowed_roles: ["a", "b*"] });
    const shown = await kit.read("config/db");
    assert.deepEqual(shown["allowed_roles"], ["a", "b*"]);
    assert.deepEqual(shown["connection_details"], { host: "127.0.0.1", port: redis.port, username: "root" });
    assert.ok(!JSON.stringify(shown).includes("rootpw"));
  });

  test("old connections are closed when the configuration changes, is deleted or the engine stops", async () => {
    await kit.write("config/db", config());
    await kit.write("roles/r", { db_name: "db" });
    await kit.read("creds/r");
    assert.equal(redis.connections, 1);
    await kit.write("config/db", config());
    await until(() => redis.connections === 1, "the old connection to end");
    await kit.call("delete", "config/db");
    await until(() => redis.connections === 0, "all connections to end");
    await kit.write("config/db", config());
    await kit.stop();
    await until(() => redis.connections === 0, "all connections to end");
  });

  test("requests go on while the configuration changes", async () => {
    await kit.write("config/db", config());
    await kit.write("roles/r", { db_name: "db" });
    await kit.restart();
    await Promise.all(Array.from({ length: 30 }, (_, i) => i % 5 === 0 ? kit.write("config/db", { allowed_roles: "*" }) : i % 7 === 0 ? kit.write("reset/db") : kit.read("creds/r")));
    // One pool keeps up to four.
    await until(() => redis.connections <= 4, "old connections to end");
    await kit.stop();
    await until(() => redis.connections === 0, "all connections to end");
  });

  test("a connection the database dropped is replaced without an error", async () => {
    await kit.write("config/db", config());
    await kit.write("roles/r", { db_name: "db" });
    await kit.read("creds/r");
    const port = redis.port;
    await redis.close();
    await assert.rejects(kit.read("creds/r"), /connection refused|ECONNRESET/);
    redis = Object.assign(await FakeRedis.start(), {});
    await kit.write("config/db", { port: redis.port });
    assert.notEqual(redis.port, port);
    assert.ok((await kit.read("creds/r"))["username"]);
  });
});

describe("dynamic roles", () => {
  test("a user is made with the rights of the role and removed with its lease", async () => {
    await kit.write("config/db", config());
    await kit.write("roles/r", { db_name: "db", creation_statements: '["~cache:*","+get"]', default_ttl: "10m" });
    const answer = await kit.call("read", "creds/r");
    const { username, password } = answer.data as { username: string; password: string };
    assert.match(username, /^V_TOKEN_R_[A-Z0-9]{20}_\d{10}$/);
    assert.ok(redis.accepts(username, password));
    assert.deepEqual(redis.users.get(username)!.rules, ["~cache:*", "+get"]);
    assert.equal(answer.secret!.ttl, 600);
    assert.ok(!JSON.stringify(answer.secret!.internalData).includes(password));
    await kit.renew(answer, 60);
    await kit.revoke(answer);
    assert.ok(!redis.users.has(username));
    await kit.revoke(answer);
  });

  test("a lease can be revoked after its role is gone, but not renewed", async () => {
    await kit.write("config/db", config());
    await kit.write("roles/r", { db_name: "db" });
    const answer = await kit.call("read", "creds/r");
    await kit.call("delete", "roles/r");
    await assert.rejects(kit.renew(answer, 60), /could not find role with name "r"/);
    await kit.revoke(answer);
    assert.ok(!redis.users.has(String(answer.data!["username"])));
  });

  test("revoking fails while the database is away, so that it is tried again", async () => {
    await kit.write("config/db", config());
    await kit.write("roles/r", { db_name: "db" });
    const answer = await kit.call("read", "creds/r");
    redis.down = true;
    await assert.rejects(kit.revoke(answer));
    redis.down = false;
    await kit.revoke(answer);
    assert.ok(!redis.users.has(String(answer.data!["username"])));
  });

  test("only allowed roles get users, and names are shared with static roles", async () => {
    await kit.write("config/db", config({ allowed_roles: "web-*" }));
    await kit.write("roles/other", { db_name: "db" });
    await assert.rejects(kit.read("creds/other"), /"other" is not an allowed role/);
    redis.users.set("app", { password: "", rules: [] });
    await assert.rejects(kit.write("static-roles/other", { db_name: "db", username: "app", rotation_period: "1h" }), /names must be unique/);
    await kit.write("static-roles/web-1", { db_name: "db", username: "app", rotation_period: "1h" });
    await assert.rejects(kit.write("roles/web-1", { db_name: "db" }), /names must be unique/);
  });
});

describe("rotating the root user", () => {
  beforeEach(async () => {
    await kit.write("config/db", config());
    await kit.write("roles/r", { db_name: "db" });
  });

  test("the new password works at once, after a restart, and leaves no note behind", async () => {
    await kit.write("rotate-root/db");
    assert.ok(!redis.accepts("root", "rootpw"));
    assert.ok(await rootPassword());
    await kit.restart();
    assert.ok(await rootPassword());
    assert.deepEqual(await kit.stored("note/"), []);
  });

  test("a lost answer doesn't lock us out, whether the change was made or not", async () => {
    for (const trouble of ["before", "after"] as const) {
      redis.trouble = trouble;
      await kit.write("rotate-root/db").catch((error: Error) => assert.match(error.message, /failed to update user/));
      assert.ok(await rootPassword(), trouble);
      await kit.restart();
      assert.ok(await rootPassword(), trouble);
    }
  });

  test("a crash between the change and saving it is healed at the next start", async () => {
    kit.disk.onWrite = () => {
      if (!redis.accepts("root", "rootpw")) throw new Error("killed");
    };
    await assert.rejects(kit.write("rotate-root/db"), /killed/);
    kit.disk.onWrite = undefined;
    assert.ok(!redis.accepts("root", "rootpw"));
    await kit.restart();
    assert.ok(await rootPassword());
    assert.deepEqual(await kit.stored("note/"), []);
  });

  test("after such a crash the configuration can be changed without the password, which nobody knows", async () => {
    kit.disk.onWrite = () => {
      if (!redis.accepts("root", "rootpw")) throw new Error("killed");
    };
    await assert.rejects(kit.write("rotate-root/db"), /killed/);
    kit.disk.onWrite = undefined;
    await kit.restart();
    await kit.write("config/db", { allowed_roles: ["r"] });
    assert.ok(await rootPassword());
  });

  test("a change that may have arrived is not forgotten when the next one fails too", async () => {
    redis.trouble = "after";
    kit.disk.onWrite = () => {
      if (!redis.accepts("root", "rootpw")) throw new Error("killed");
    };
    await assert.rejects(kit.write("rotate-root/db"));
    kit.disk.onWrite = undefined;
    redis.down = true;
    await kit.restart();
    await assert.rejects(kit.write("rotate-root/db"));
    await assert.rejects(kit.write("rotate-root/db"));
    redis.down = false;
    assert.ok(await rootPassword());
  });

  test("a refusal keeps the old password, and rotations at the same time both work", async () => {
    redis.trouble = "refuse";
    await assert.rejects(kit.write("rotate-root/db"), /ERR not now/);
    assert.ok(redis.accepts("root", "rootpw"));
    assert.deepEqual(await kit.stored("note/"), []);
    await Promise.all([kit.write("rotate-root/db"), kit.write("rotate-root/db"), kit.read("creds/r"), kit.write("rotate-root/db")]);
    assert.ok(await rootPassword());
  });
});

describe("static roles", () => {
  const works = async (name = "s"): Promise<boolean> => {
    const shown = await kit.read(`static-creds/${name}`);
    return redis.accepts(String(shown["username"]), String(shown["password"]));
  };

  beforeEach(async () => {
    redis.users.set("app", { password: "", rules: ["+get"] });
    await kit.write("config/db", config());
  });

  test("a new role takes over the password, and rotating changes it", async () => {
    await kit.write("static-roles/s", { db_name: "db", username: "app", rotation_period: "1h" });
    assert.ok(await works());
    const first = await kit.read("static-creds/s");
    assert.equal(first["ttl"], 3600);
    await kit.write("rotate-role/s");
    assert.notEqual((await kit.read("static-creds/s"))["password"], first["password"]);
    assert.ok(await works());
    assert.deepEqual(await kit.stored("note/"), []);
  });

  test("a role whose first rotation fails is not stored", async () => {
    await assert.rejects(kit.write("static-roles/s", { db_name: "db", username: "nobody", rotation_period: "1h" }), /user "nobody" does not exist/);
    assert.deepEqual(await kit.stored("static-role/"), []);
    assert.deepEqual(await kit.stored("note/"), []);
    assert.ok(!redis.users.has("nobody"));
  });

  test("a crash between the change and saving it is healed by the queue after the start", async () => {
    await kit.write("static-roles/s", { db_name: "db", username: "app", rotation_period: "24h" });
    let writes = 0;
    kit.disk.onWrite = () => {
      if (++writes === 2) throw new Error("killed");
    };
    await assert.rejects(kit.write("rotate-role/s"), /killed/);
    kit.disk.onWrite = undefined;
    assert.ok(!(await works()), "the database is one step ahead");
    await kit.restart(false);
    await new Promise((resolve) => { setTimeout(resolve, 1200); });
    assert.ok(!(await works()), "a node that is not active leaves passwords alone");
    await kit.restart();
    await until(works, "the queue to finish the rotation");
    assert.deepEqual(await kit.stored("note/"), []);
  });

  test("a lost answer is settled by the next attempt with the same password", async () => {
    await kit.write("static-roles/s", { db_name: "db", username: "app", rotation_period: "24h" });
    redis.trouble = "after";
    await assert.rejects(kit.write("rotate-role/s"), /retries will continue in the background/);
    const sent = redis.commands.at(-1)!.at(-1);
    await kit.write("rotate-role/s");
    assert.equal(redis.commands.at(-1)!.at(-1), sent);
    assert.ok(await works());
  });

  test("the queue goes on after a restart and rotates what is due", async () => {
    await kit.write("static-roles/s", { db_name: "db", username: "app", rotation_period: "5s" });
    const first = await kit.read("static-creds/s");
    await kit.restart();
    await new Promise((resolve) => { setTimeout(resolve, 1000); });
    assert.equal((await kit.read("static-creds/s"))["password"], first["password"], "not due yet");
    await until(async () => (await kit.read("static-creds/s"))["password"] !== first["password"], "the rotation", 7000);
    assert.ok(await works());
  });

  test("a deleted role is not rotated any more, and the password stays as it is", async () => {
    await kit.write("static-roles/s", { db_name: "db", username: "app", rotation_period: "5s" });
    const { password } = await kit.read("static-creds/s");
    await kit.call("delete", "static-roles/s");
    await assert.rejects(kit.read("static-creds/s"), /unknown role: s/);
    assert.ok(redis.accepts("app", String(password)));
  });

  test("passwords don't show up in the log", async () => {
    await kit.write("static-roles/s", { db_name: "db", username: "app", rotation_period: "1h" });
    redis.trouble = "before";
    await assert.rejects(kit.write("rotate-role/s"));
    await kit.write("rotate-role/s");
    assert.ok(!kit.log.join("\n").includes("pw-"));
  });
});

