/** One change inside a commit. A missing value deletes the key. */
export interface StorageOp {
  readonly key: string;
  readonly value: Uint8Array | undefined;
}

export interface ListOptions {
  /** Only names that sort after this one. */
  after?: string | undefined;
  /** At most this many names. Zero or less means all. */
  limit?: number | undefined;
}

/** What a place to keep bytes has to offer. Everything above it is already encrypted. */
export interface PhysicalStorage {
  /** Name shown as `storage_type` in the seal status. */
  readonly type: string;
  get(key: string): Promise<Uint8Array | undefined>;
  /** Direct children in UTF-8 byte order. The prefix is empty or ends in "/". Folders end in "/". */
  list(prefix: string, options?: ListOptions): Promise<string[]>;
  /** Applies all changes or none. The promise resolves once they survive a crash. */
  commit(ops: readonly StorageOp[]): Promise<void>;
  close(): Promise<void>;
}

export function checkKey(key: string): void {
  if (key.includes("\0") || key.split("/").includes("..")) throw new Error("path cannot contain parent references or null bytes");
}
