import { CommitProgress } from "./commit-progress.ts";
import { closeSync, mkdirSync, openSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import type { DatabaseSync, StatementSync } from "node:sqlite";
import { checkKey, type ListOptions, type PhysicalStorage, type StorageOp } from "./physical.ts";

type Sqlite = typeof import("node:sqlite");

/** Loads the built-in SQLite without the notice that older Node versions print for it. */
export function loadSqlite(): Sqlite {
  const emit = process.emitWarning;
  process.emitWarning = ((warning: string | Error, ...rest: unknown[]) => {
    if (String(warning).includes("SQLite")) return;
    (emit as (...args: unknown[]) => void).call(process, warning, ...rest);
  }) as typeof process.emitWarning;
  try {
    return createRequire(import.meta.url)("node:sqlite") as Sqlite;
  } finally {
    process.emitWarning = emit;
  }
}

/** Ordered key-value table in one SQLite file. All calls are synchronous. */
export class SqliteTable {
  readonly db: DatabaseSync;
  readonly #get: StatementSync;
  readonly #put: StatementSync;
  readonly #delete: StatementSync;
  readonly #from: StatementSync;
  readonly #fromAfter: StatementSync;

  /**
   * `durable` makes every commit wait for the disk. Leave it off when a log in front takes care of that.
   * `shared` lets other connections of this process read the file and leaves checkpoints to them.
   */
  constructor(file: string, { durable, shared }: { durable: boolean; shared?: boolean }) {
    mkdirSync(dirname(file), { recursive: true, mode: 0o700 });
    const { DatabaseSync } = loadSqlite();
    // SQLite gives its other files the mode of this one.
    closeSync(openSync(file, "a", 0o600));
    this.db = new DatabaseSync(file, { timeout: 2000 });
    this.db.exec(`${shared ? "PRAGMA wal_autocheckpoint = 0;" : "PRAGMA locking_mode = EXCLUSIVE;"} PRAGMA journal_mode = WAL; PRAGMA synchronous = ${durable ? "FULL" : "NORMAL"};
      PRAGMA cache_size = -65536; PRAGMA temp_store = MEMORY; PRAGMA secure_delete = ON;
      CREATE TABLE IF NOT EXISTS entries (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value BLOB NOT NULL) WITHOUT ROWID;`);
    this.#get = this.db.prepare("SELECT value FROM entries WHERE key = ?");
    this.#put = this.db.prepare("INSERT INTO entries (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value");
    this.#delete = this.db.prepare("DELETE FROM entries WHERE key = ?");
    this.#from = this.db.prepare("SELECT key FROM entries WHERE key >= ? AND key < ? ORDER BY key LIMIT ?");
    this.#fromAfter = this.db.prepare("SELECT key FROM entries WHERE key > ? AND key < ? ORDER BY key LIMIT ?");
  }

  get(key: string): Uint8Array | undefined {
    return this.#get.get(key)?.["value"] as Uint8Array | undefined;
  }

  apply(ops: Iterable<StorageOp>): void {
    for (const op of ops) {
      if (op.value) this.#put.run(op.key, op.value);
      else this.#delete.run(op.key);
    }
  }

  transaction(work: () => void): void {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      work();
      this.db.exec("COMMIT");
    } catch (error) {
      if (this.db.isTransaction) this.db.exec("ROLLBACK");
      throw error;
    }
  }

  getMeta(key: string): Uint8Array | undefined {
    return this.db.prepare("SELECT value FROM meta WHERE key = ?").get(key)?.["value"] as Uint8Array | undefined;
  }

  setMeta(key: string, value: Uint8Array): void {
    this.db.prepare("INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value").run(key, value);
  }

  /** Walks the children of a prefix and jumps over the content of folders instead of reading it. */
  list(prefix: string, options?: ListOptions): string[] {
    const end = prefix === "" ? "\u{10ffff}" : prefix.slice(0, -1) + String.fromCharCode(prefix.charCodeAt(prefix.length - 1) + 1);
    const limit = options?.limit && options.limit > 0 ? options.limit : Infinity;
    const names: string[] = [];
    let cursor = prefix;
    let inclusive = true;
    if (options?.after) {
      // Continue behind a folder by starting at the first key that can't be inside it.
      cursor = prefix + (options.after.endsWith("/") ? `${options.after.slice(0, -1)}0` : options.after);
      inclusive = options.after.endsWith("/");
    }
    while (names.length < limit) {
      const size = Math.min(limit - names.length, 1000);
      const rows = (inclusive ? this.#from : this.#fromAfter).all(cursor, end, size) as { key: string }[];
      if (rows.length === 0) break;
      let jumped = false;
      for (const { key } of rows) {
        const rest = key.slice(prefix.length);
        const slash = rest.indexOf("/");
        if (slash < 0) {
          names.push(rest);
          continue;
        }
        names.push(rest.slice(0, slash + 1));
        // "0" is the character right after "/".
        cursor = `${prefix}${rest.slice(0, slash)}0`;
        inclusive = true;
        jumped = true;
        break;
      }
      if (jumped) continue;
      if (rows.length < size) break;
      cursor = rows[rows.length - 1]!.key;
      inclusive = false;
    }
    return names;
  }

  *scan(): Generator<{ key: string; value: Uint8Array }> {
    for (const row of this.db.prepare("SELECT key, value FROM entries ORDER BY key").iterate()) {
      yield row as unknown as { key: string; value: Uint8Array };
    }
  }

  close(): void {
    if (this.db.isOpen) this.db.close();
  }
}

/** A second connection that keeps seeing the state of the moment it was opened. */
export function openReader(file: string): { applied: Uint8Array | undefined; rows(): IterableIterator<{ key: string; value: Uint8Array }>; sizes(): IterableIterator<{ key: number; value: number }>; close(): void } {
  const { DatabaseSync } = loadSqlite();
  const db = new DatabaseSync(file, { timeout: 5000 });
  db.exec("BEGIN");
  return {
    applied: db.prepare("SELECT value FROM meta WHERE key = 'applied'").get()?.["value"] as Uint8Array | undefined,
    rows: () => db.prepare("SELECT key, value FROM entries ORDER BY key").iterate() as unknown as IterableIterator<{ key: string; value: Uint8Array }>,
    sizes: () => db.prepare("SELECT length(CAST(key AS BLOB)) AS key, length(value) AS value FROM entries").iterate() as unknown as IterableIterator<{ key: number; value: number }>,
    close: () => db.close(),
  };
}

/** Single server storage in one file. Writes that arrive together share one trip to the disk. */
export class FileStorage implements PhysicalStorage {
  readonly type = "file";
  readonly #table: SqliteTable;
  readonly #progress: CommitProgress;
  #pending: { ops: readonly StorageOp[]; resolve: () => void; reject: (error: unknown) => void }[] = [];

  constructor(directory: string) {
    const file = directory + "/vault.db";
    this.#table = new SqliteTable(file, { durable: true });
    let progress: CommitProgress | undefined;
    try {
      this.#table.transaction(() => { progress = new CommitProgress(this.#table.db, file, loadSqlite().DatabaseSync); });
      this.#progress = progress!;
    } catch (error) {
      progress?.close();
      this.#table.close();
      throw error;
    }
  }

  async get(key: string): Promise<Uint8Array | undefined> {
    return this.#table.get(key);
  }

  async list(prefix: string, options?: ListOptions): Promise<string[]> {
    return this.#table.list(prefix, options);
  }

  commit(ops: readonly StorageOp[]): Promise<void> {
    return new Promise((resolve, reject) => {
      for (const op of ops) checkKey(op.key);
      if (this.#pending.length === 0) setImmediate(() => this.#flush());
      this.#pending.push({ ops, resolve, reject });
    });
  }

  #flush(): void {
    const batch = this.#pending;
    this.#pending = [];
    if (batch.length === 0) return;
    try {
      let generation = 0;
      this.#table.transaction(() => {
        for (const item of batch) this.#table.apply(item.ops);
        generation = this.#progress.next();
      });
      this.#progress.acknowledge(generation);
    } catch (error) {
      for (const item of batch) item.reject(error);
      return;
    }
    for (const item of batch) item.resolve();
  }

  async close(): Promise<void> {
    this.#flush();
    this.#progress.close();
    this.#table.close();
  }
}
