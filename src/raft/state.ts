import { closeSync, constants, fsyncSync, mkdirSync, openSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { join } from "node:path";
import { Worker } from "node:worker_threads";
import { SqliteTable, openReader } from "../storage/sqlite.ts";
import type { ListOptions, StorageOp } from "../storage/physical.ts";
import { ENTRY, syncDirectory, type Entry } from "./log.ts";
import { NeedsSnapshotError, type SnapshotMeta, type SnapshotSource, type StateMachine } from "./node.ts";
import { writeFileDurable } from "./term-store.ts";

const EMPTY: SnapshotMeta = { index: 0, term: 0, members: [], membersIndex: 0 };

// ---- Changes as bytes -------------------------------------------------------------------------------------------

/** Packs the changes of one commit into a log entry. */
export function encodeOps(ops: readonly StorageOp[]): Buffer {
  const parts: Buffer[] = [];
  for (const { key, value } of ops) {
    const name = Buffer.from(key);
    const head = Buffer.allocUnsafe(8);
    head.writeUInt32BE(name.length, 0);
    head.writeUInt32BE(value ? value.length + 1 : 0, 4);
    parts.push(head, name);
    if (value) parts.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
  }
  return Buffer.concat(parts);
}

export function decodeOps(data: Buffer): StorageOp[] {
  const out: StorageOp[] = [];
  for (let at = 0; at < data.length;) {
    const nameSize = data.readUInt32BE(at);
    const valueSize = data.readUInt32BE(at + 4);
    const from = at + 8 + nameSize;
    const key = data.toString("utf8", at + 8, from);
    at = valueSize === 0 ? from : from + valueSize - 1;
    out.push({ key, value: valueSize === 0 ? undefined : data.subarray(from, at) });
  }
  return out;
}

function varint(value: number): Buffer {
  const bytes: number[] = [];
  for (; value > 127; value = Math.floor(value / 128)) bytes.push((value % 128) | 0x80);
  bytes.push(value);
  return Buffer.from(bytes);
}

/** One key and value the way snapshot files hold them: a message with field 1 and 2, with its length in front. */
export function encodeRow(key: string, value: Uint8Array): Buffer {
  const name = Buffer.from(key);
  const head = Buffer.concat([Buffer.from([0x0a]), varint(name.length), name, Buffer.from([0x12]), varint(value.length)]);
  return Buffer.concat([varint(head.length + value.length), head, value]);
}

/** Size of `encodeRow` for a key and a value of so many bytes. */
function rowSize(key: number, value: number): number {
  const inner = 2 + varint(key).length + key + varint(value).length + value;
  return varint(inner).length + inner;
}

/** Cuts a stream of rows into rows, whatever size its chunks have. */
export async function* decodeRows(content: AsyncIterable<Uint8Array>): AsyncGenerator<{ key: string; value: Buffer }> {
  let rest: Buffer = Buffer.alloc(0);
  const readVarint = (data: Buffer, at: number): [number, number] | undefined => {
    let value = 0;
    for (let i = 0; i < 6; i++) {
      const byte = data[at + i];
      if (byte === undefined) return undefined;
      value += (byte & 0x7f) * 128 ** i;
      if (byte < 0x80) return [value, at + i + 1];
    }
    throw new Error("the snapshot is damaged");
  };
  for await (const chunk of content) {
    rest = rest.length === 0 ? Buffer.from(chunk.buffer, chunk.byteOffset, chunk.byteLength) : Buffer.concat([rest, chunk]);
    let at = 0;
    for (;;) {
      const size = readVarint(rest, at);
      if (!size || rest.length < size[1] + size[0]) break;
      const end = size[1] + size[0];
      let key = "";
      let value = Buffer.alloc(0);
      for (let field = size[1]; field < end;) {
        const tag = rest[field]!;
        const length = readVarint(rest, field + 1);
        if (!length || length[1] + length[0] > end) throw new Error("the snapshot is damaged");
        const bytes = rest.subarray(length[1], length[1] + length[0]);
        if (tag === 0x0a) key = bytes.toString();
        else if (tag === 0x12) value = Buffer.from(bytes);
        field = length[1] + length[0];
      }
      yield { key, value };
      at = end;
    }
    rest = rest.subarray(at);
  }
  if (rest.length > 0) throw new Error("the snapshot is incomplete");
}

// ---- State ------------------------------------------------------------------------------------------------------

export interface StateEvents {
  /** Keys that were changed by a batch. */
  changed(keys: readonly string[]): void;
  /** Everything may be different now. */
  replaced(meta: SnapshotMeta): void;
  /** Finds the content a restore entry talks about. */
  restore?(data: Buffer): Promise<AsyncIterable<Uint8Array> | undefined>;
}

/**
 * The replicated keys and values in one SQLite file. The log in front of it makes changes durable, so commits here
 * don't wait for the disk; a worker thread moves them into the file from time to time.
 */
export class RaftState implements StateMachine {
  readonly #directory: string;
  readonly #events: StateEvents;
  #file = "";
  #table!: SqliteTable;
  #applied: SnapshotMeta = EMPTY;
  #saver: Saver | undefined;

  constructor(directory: string, events: StateEvents) {
    this.#directory = directory;
    this.#events = events;
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    let name = "state-1.db";
    try {
      name = readFileSync(join(directory, "current"), "utf8").trim();
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      writeFileDurable(join(directory, "current"), name);
    }
    this.#clean(name);
    this.#open(name);
  }

  /** Removes what a crash during a swap left behind. */
  #clean(current: string): void {
    for (const name of readdirSync(this.#directory)) {
      if (/^state-\d+\.db/.test(name) && !name.startsWith(current)) rmSync(join(this.#directory, name), { force: true });
    }
  }

  #open(name: string): void {
    this.#file = join(this.#directory, name);
    this.#table = new SqliteTable(this.#file, { durable: false, shared: true });
    const saved = this.#table.getMeta("applied");
    this.#applied = saved ? (JSON.parse(Buffer.from(saved).toString()) as SnapshotMeta) : EMPTY;
    this.#saver = new Saver(this.#file);
  }

  get applied(): SnapshotMeta {
    return this.#applied;
  }

  get(key: string): Uint8Array | undefined {
    return this.#table.get(key);
  }

  list(prefix: string, options?: ListOptions): string[] {
    return this.#table.list(prefix, options);
  }

  apply(entries: readonly Entry[], applied: SnapshotMeta): void | Promise<void> {
    if (entries[0]?.type === ENTRY.restore) return this.#restore(entries[0], applied);
    const keys: string[] = [];
    this.#table.transaction(() => {
      for (const entry of entries) {
        if (entry.type !== ENTRY.change) continue;
        const ops = decodeOps(entry.data);
        this.#table.apply(ops);
        for (const op of ops) keys.push(op.key);
      }
      this.#table.setMeta("applied", Buffer.from(JSON.stringify(applied)));
    });
    this.#applied = applied;
    if (keys.length > 0) this.#events.changed(keys);
  }

  async #restore(entry: Entry, applied: SnapshotMeta): Promise<void> {
    const content = await this.#events.restore?.(entry.data);
    if (!content) throw new NeedsSnapshotError("the content of a restore is not on this server");
    await this.install(applied, content);
  }

  /** Reads a frozen view of the state while the live one goes on. */
  snapshot(): SnapshotSource & { size(): Promise<number> } {
    const reader = openReader(this.#file);
    let open = true;
    const close = (): void => {
      if (open) reader.close();
      open = false;
    };
    return {
      meta: reader.applied ? (JSON.parse(Buffer.from(reader.applied).toString()) as SnapshotMeta) : this.#applied,
      content: (async function* () {
        try {
          let parts: Buffer[] = [];
          let size = 0;
          for (const { key, value } of reader.rows()) {
            const row = encodeRow(key, value);
            parts.push(row);
            size += row.length;
            if (size < 262_144) continue;
            yield Buffer.concat(parts);
            parts = [];
            size = 0;
          }
          if (size > 0) yield Buffer.concat(parts);
        } finally {
          close();
        }
      })(),
      close,
      size: async () => {
        let size = 0;
        let count = 0;
        for (const { key, value } of reader.sizes()) {
          const row = rowSize(key, value);
          size += row;
          if (++count % 10_000 === 0) await new Promise((resolve) => setImmediate(resolve));
        }
        return size;
      },
    };
  }

  /** Builds the new state next to the old one and swaps them in one step. */
  async install(meta: SnapshotMeta, content: AsyncIterable<Uint8Array>): Promise<void> {
    const name = `state-${Number(/state-(\d+)/.exec(this.#file)![1]) + 1}.db`;
    const file = join(this.#directory, name);
    for (const end of ["", "-wal", "-shm"]) rmSync(file + end, { force: true });
    const table = new SqliteTable(file, { durable: false, shared: true });
    try {
      let batch: StorageOp[] = [];
      let size = 0;
      const save = (): void => {
        table.transaction(() => table.apply(batch));
        batch = [];
        size = 0;
      };
      for await (const { key, value } of decodeRows(content)) {
        batch.push({ key, value });
        size += value.length;
        if (batch.length < 2000 && size < 4_194_304) continue;
        save();
        await new Promise((resolve) => setImmediate(resolve));
      }
      save();
      table.setMeta("applied", Buffer.from(JSON.stringify(meta)));
      table.close();
    } catch (error) {
      table.close();
      for (const end of ["", "-wal", "-shm"]) rmSync(file + end, { force: true });
      throw error;
    }
    const fd = openSync(file, constants.O_RDONLY);
    fsyncSync(fd);
    closeSync(fd);
    syncDirectory(this.#directory);
    writeFileDurable(join(this.#directory, "current"), name);
    await this.#saver?.stop();
    this.#table.close();
    this.#open(name);
    this.#clean(name);
    this.#events.replaced(meta);
  }

  /** Makes sure the file holds the current state even after a power loss. Returns the index it is good for. */
  async save(): Promise<SnapshotMeta> {
    const { applied } = this;
    await this.#saver!.save();
    return applied;
  }

  async close(): Promise<void> {
    await this.#saver?.stop();
    this.#table.close();
  }
}

/** Runs the checkpoints of the database in a thread, because they wait for the disk. */
class Saver {
  readonly #worker: Worker;
  readonly #timer: NodeJS.Timeout;
  #calls: { resolve: () => void; reject: (error: Error) => void }[] = [];
  #stopped = false;

  constructor(file: string) {
    // The ending depends on whether this runs from source or from the build.
    this.#worker = new Worker(new URL(`./save-worker${import.meta.url.slice(import.meta.url.lastIndexOf("."))}`, import.meta.url), { workerData: { file }, stderr: false });
    this.#worker.unref();
    this.#worker.on("message", (problem: string | null) => {
      const call = this.#calls.shift();
      if (problem) call?.reject(new Error(problem));
      else call?.resolve();
    });
    this.#worker.on("error", (error) => {
      this.#stopped = true;
      for (const call of this.#calls.splice(0)) call.reject(error as Error);
    });
    this.#timer = setInterval(() => void this.save().catch(() => undefined), 5000);
    this.#timer.unref();
  }

  save(): Promise<void> {
    if (this.#stopped) return Promise.reject(new Error("the state is closed"));
    return new Promise((resolve, reject) => {
      this.#calls.push({ resolve, reject });
      this.#worker.postMessage("save");
    });
  }

  async stop(): Promise<void> {
    clearInterval(this.#timer);
    if (this.#stopped) return;
    await this.save().catch(() => undefined);
    this.#stopped = true;
    await this.#worker.terminate();
  }
}
