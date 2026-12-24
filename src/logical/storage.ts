import type { ListOptions, StorageOp } from "../storage/physical.ts";

/** The encrypted storage an engine works with. Keys are relative to the engine's own area. */
export interface Storage {
  get(key: string): Promise<Buffer | undefined>;
  put(key: string, value: Uint8Array | string): Promise<void>;
  delete(key: string): Promise<void>;
  /** Direct children of a prefix, folders with a "/" at the end. The prefix is "" or ends in "/". */
  list(prefix: string, options?: ListOptions): Promise<string[]>;
  getJson<T>(key: string): Promise<T | undefined>;
  putJson(key: string, value: unknown): Promise<void>;
  /** Several changes that are stored together or not at all. */
  write(ops: readonly StorageOp[]): Promise<void>;
  /**
   * Collects the writes made through `tx` and stores them in one step at the end. Reads through `tx` see
   * them already. It does not lock: hold a mutex when others may change the same keys.
   */
  transaction<T>(work: (tx: Storage) => Promise<T>): Promise<T>;
  /** Every key below the prefix, however deep. */
  listAll(prefix?: string): Promise<string[]>;
  deleteAll(prefix?: string): Promise<void>;
  view(prefix: string): Storage;
}
