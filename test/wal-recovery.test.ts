import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, rmSync, statSync, truncateSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { FileStorage } from "../src/storage/sqlite.ts";

test("recovery rejects loss of acknowledged WAL frames but permits an intact crash copy", async (t) => {
  const root = mkdtempSync(join(tmpdir(), "wal-recovery-"));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const file = "vault.db";
  const writer = new FileStorage(root);
  const snapshot = () => {
    const copy = mkdtempSync(join(root, "copy-"));
    for (const suffix of ["", "-wal", ".progress"]) {
      copyFileSync(join(root, file + suffix), join(copy, file + suffix));
    }
    return copy;
  };
  try {
    for (let id = 0; id < 40; id++) {
      await writer.commit([{ key: "key/" + id, value: Uint8Array.of(id) }]);
    }
    const intact = new FileStorage(snapshot());
    try {
      assert.equal((await intact.list("key/")).length, 40);
    } finally { await intact.close(); }
    const broken = snapshot();
    const wal = join(broken, file + "-wal");
    truncateSync(wal, Math.floor(statSync(wal).size / 2));
    assert.throws(() => new FileStorage(broken), /Unsafe SQLite recovery/);
    assert.throws(() => new FileStorage(broken), /Unsafe SQLite recovery/);
    const missing = snapshot();
    rmSync(join(missing, file + ".progress"));
    assert.throws(() => new FileStorage(missing), /Unsafe SQLite recovery/);
  } finally { await writer.close(); }
  await new FileStorage(root).close();
});
