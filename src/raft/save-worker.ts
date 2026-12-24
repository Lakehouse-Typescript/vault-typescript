import { parentPort, workerData } from "node:worker_threads";
import { loadSqlite } from "../storage/sqlite.ts";

/** Moves committed changes from the side file into the database, away from the thread that serves requests. */
const { file } = workerData as { file: string };
const { DatabaseSync } = loadSqlite();
const db = new DatabaseSync(file, { timeout: 5000 });
db.exec("PRAGMA synchronous = NORMAL; PRAGMA wal_autocheckpoint = 0;");

parentPort!.on("message", () => {
  try {
    const row = db.prepare("PRAGMA wal_checkpoint(PASSIVE)").get() as { busy: number; log: number; checkpointed: number };
    parentPort!.postMessage(row.log === row.checkpointed ? null : `a reader holds back ${row.log - row.checkpointed} pages`);
  } catch (error) {
    parentPort!.postMessage(error instanceof Error ? error.message : String(error));
  }
});
