import assert from "node:assert/strict";
import { describe, it, mock } from "node:test";
import { kvBackend } from "../src/builtin/logical/kv.ts";
import { parseJson } from "../src/util/json.ts";
import { EngineKit } from "./engine-kit.ts";

const HOUR = 3_600_000;
/** Clocks of the server never go back, so every test has a day of its own. */
let day = Date.parse("2026-01-01T00:00:00Z");

/** A versioned store and a clock that only the test moves. */
async function versioned(run: (kit: EngineKit, end: (path: string, version: number) => Promise<string>, pass: (hours: number) => void) => Promise<void>): Promise<void> {
  const start = (day += 24 * HOUR);
  mock.timers.enable({ apis: ["Date"], now: start });
  try {
    const kit = await EngineKit.start((config) => kvBackend({ ...config, options: { version: "2" } }));
    await run(kit, async (path, version) => {
      const { versions } = (await kit.read(`metadata/${path}`)).data as { versions: Record<string, { deletion_time: string }> };
      return versions[version]!.deletion_time.slice(11, 19);
    }, (hours) => mock.timers.setTime(start + hours * HOUR + 1000));
  } finally {
    mock.timers.reset();
  }
}

describe("listing live versions", () => {
  it("fills pages past deleted, destroyed and expired versions", () => versioned(async (kit, _end, pass) => {
    await kit.write("metadata/c", { delete_version_after: "1h" });
    for (const key of ["a", "b", "c", "d", "e/child", "f", "g"]) await kit.write("data/" + key, { data: { n: 1 } });
    await kit.call("delete", "data/a");
    await kit.write("destroy/b", { versions: [1] });
    await kit.call("delete", "data/f");
    pass(2);

    const page = { exclude_deleted: true, limit: 2 };
    assert.deepEqual((await kit.call("list", "metadata/", { limit: 2 })).data, { keys: ["a", "b"] });
    assert.deepEqual((await kit.call("list", "metadata/", { ...page, limit: 1 })).data, { keys: ["d"] });
    assert.deepEqual((await kit.call("list", "metadata/", page)).data, { keys: ["d", "e/"] });
    assert.deepEqual((await kit.call("list", "metadata/", { ...page, after: "e/" })).data, { keys: ["g"] });
    assert.equal((await kit.refused("metadata/", { ...page, after: "g" }, "list")).status, 404);
    const detail = (await kit.call("list", "detailed-metadata/", page)).data;
    assert.deepEqual(detail, { keys: ["d", "e/"], key_info: { d: (await kit.read("metadata/d")).data, "e/": {} } });
  }));
});

describe("versions with an end of life", () => {
  it("go away by themselves", () => versioned(async (kit, end, pass) => {
    await kit.write("metadata/a", { delete_version_after: "2h" });
    await kit.write("data/a", { data: { x: 1 } });
    assert.equal(await end("a", 1), "02:00:00");
    pass(2);
    assert.equal((await kit.read("data/a") as { status?: number }).status, 404);
  }));

  it("get a full life again when they are brought back", () => versioned(async (kit, end, pass) => {
    await kit.write("metadata/a", { delete_version_after: "2h" });
    await kit.write("data/a", { data: { x: 1 } });
    pass(5);
    await kit.write("undelete/a", { versions: [1] });
    assert.equal(await end("a", 1), "07:00:01");
    assert.deepEqual(((await kit.read("data/a")).data as { data: unknown }).data, { x: 1 });
    pass(7.001);
    assert.equal((await kit.read("data/a") as { status?: number }).status, 404);
  }));

  it("take the shorter time of key and mount, and zero leaves it to the mount", () => versioned(async (kit, end) => {
    await kit.write("config", { delete_version_after: "3h" });
    await kit.write("metadata/a", { delete_version_after: "0s" });
    await kit.write("data/a", { data: {} });
    assert.equal(await end("a", 1), "03:00:00");
    await kit.write("metadata/a", { delete_version_after: "1h" });
    await kit.write("data/a", { data: {} });
    assert.equal(await end("a", 2), "01:00:00");
    await kit.write("config", { delete_version_after: "-1s" });
    await kit.write("data/a", { data: {} });
    assert.equal(await end("a", 3), "");
  }));
});

describe("numeric values in versioned secrets", () => {
  for (const migrate of [false, true]) {
    it(`keeps exact JSON through ${migrate ? "a v1 upgrade" : "a v2 write"}, PATCH and restart`, async () => {
      let version = migrate ? "1" : "2";
      const kit = await EngineKit.start(async (config) => {
        const backend = await kvBackend({ ...config, options: { version } });
        await backend.initialize?.();
        return backend;
      });
      const original = '{"id":9007199254740993,"parts":[1.2300,{"n":-9007199254740995}],"status":"new"}';
      const data = parseJson(original) as Record<string, unknown>;
      if (migrate) {
        await kit.write("order", data);
        version = "2";
        await kit.restart();
        assert.deepEqual(await kit.stored("kv/"), []);
      } else {
        await kit.write("data/order", { data });
      }
      const read = async (version: number) => {
        const response = await kit.call("read", "data/order", { version });
        const result = response.data as { data: unknown; metadata: { version: number } };
        assert.equal(result.metadata.version, version);
        return JSON.stringify(result.data);
      };
      assert.equal(await read(1), original);
      await kit.call("patch", "data/order", { options: { cas: 1 }, data: { status: "done" } });
      const updated = original.replace("new", "done");
      assert.equal(await read(2), updated);
      await kit.call("patch", "data/order", { data: parseJson('{"id":9007199254740997,"parts":[1.20e+30],"status":null}') });
      const decimal = '{"amount":900719925474099.3}';
      await kit.write("data/price", { data: parseJson(decimal) });
      await kit.restart();
      assert.equal(JSON.stringify((await kit.read("data/price")).data?.["data"]), decimal);
      assert.equal(await read(1), original);
      assert.equal(await read(2), updated);
      assert.equal(await read(3), '{"id":9007199254740997,"parts":[1.20e+30]}');
    });
  }
});
