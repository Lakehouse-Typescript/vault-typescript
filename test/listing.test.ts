import assert from "node:assert/strict";
import { test } from "node:test";
import { Barrier } from "../src/barrier/barrier.ts";
import { VaultClient } from "../src/client/index.ts";
import { startServer } from "../src/server/index.ts";
import { MemoryStorage } from "../src/storage/memory.ts";
import { FileStorage } from "../src/storage/sqlite.ts";
import { temporary } from "./helpers.ts";

const entry = (key: string) => ({ key, value: Uint8Array.of(1) });

test("file storage lists each folder once across batches and resumes after its entire subtree", async (t) => {
  const disk = new FileStorage(temporary(t));
  try {
    const folders = Array.from({ length: 1100 }, (_, i) => `team${String(i).padStart(4, "0")}/`);
    const children = Array.from({ length: 2200 }, (_, i) => `b/${i}`);
    await disk.commit(["a", "b", ...children, "b0", ...folders.map((name) => name + "k"), "z"].map(entry));
    const expected = ["a", "b", "b/", "b0", ...folders, "z"];
    assert.deepEqual(await disk.list(""), expected);
    const paged: string[] = [];
    for (;;) {
      const page = await disk.list("", { limit: 3, after: paged.at(-1) });
      if (!page.length) break;
      paged.push(...page);
      assert.ok(paged.length <= expected.length);
    }
    assert.deepEqual(paged, expected);
    assert.deepEqual(await disk.list("", { after: "b/1", limit: 1 }), ["b0"]);
  } finally { await disk.close(); }
});

test("the last Unicode code point can start a key at the root", async (t) => {
  const disk = new FileStorage(temporary(t));
  try {
    await disk.commit(["a", "\u{10ffff}", "\u{10ffff}more/key"].map(entry));
    assert.deepEqual(await disk.list("", { after: "a" }), ["\u{10ffff}", "\u{10ffff}more/"]);
  } finally { await disk.close(); }
});

test("the client walks all names in UTF-8 order across page boundaries", async (t) => {
  for (const kind of ["inmem", "file"]) {
    const storage = kind === "file" ? new FileStorage(temporary(t)) : new MemoryStorage();
    const server = await startServer({ dev: { listenAddress: "127.0.0.1:0" }, storage });
    const client = new VaultClient({ address: server.url, token: server.rootToken });
    try {
      const kv = client.kv();
      const paths = ["a", "\ue000", "🐾/one", "🦫"];
      for (const path of paths) await kv.write(path, { n: 1 });
      assert.deepEqual(await kv.list(), ["a", "\ue000", "🐾/", "🦫"], storage.type);
      assert.deepEqual((await client.request("SCAN", "secret/metadata")).data, { keys: paths });
      for (const pageSize of [1, 2]) {
        const found: string[] = [];
        for await (const path of kv.walk("", { pageSize })) found.push(path);
        assert.deepEqual(found, paths, storage.type);
      }
    } finally {
      await client.close();
      await server.close();
    }
  }
});

test("a buffered list uses the same order and cursor as the committed list", async () => {
  const barrier = new Barrier(new MemoryStorage());
  const root = Buffer.alloc(32);
  await barrier.initialize(root);
  await barrier.unseal(root);
  const store = barrier.view("test/");
  await store.put("\ue000", "a");
  await store.transaction(async (tx) => {
    await tx.put("🐾/one", "b");
    assert.deepEqual(await tx.list("", { after: "\ue000", limit: 1 }), ["🐾/"]);
  });
  assert.deepEqual(await store.list("", { after: "\ue000", limit: 1 }), ["🐾/"]);
});
