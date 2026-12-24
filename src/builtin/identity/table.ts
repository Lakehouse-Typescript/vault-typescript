import type { Storage } from "../../logical/storage.ts";

/** Records in memory with one storage record each. Storage always comes first. */
export class Table<T extends { readonly name: string }> {
  readonly #storage: Storage;
  readonly #key: (row: T) => string;
  readonly #builtIn: readonly T[];
  readonly #rows = new Map<string, T>();

  constructor(storage: Storage, builtIn: readonly T[] = [], key: (row: T) => string = (row) => row.name) {
    this.#key = key;
    this.#storage = storage;
    this.#builtIn = builtIn;
    this.clear();
  }

  clear(): void {
    this.#rows.clear();
    for (const row of this.#builtIn) this.#rows.set(this.#key(row), row);
  }

  async load(): Promise<void> {
    this.clear();
    for (const name of await this.#storage.list("")) {
      const row = await this.#storage.getJson<T>(name);
      if (row) this.#rows.set(name, row);
    }
  }

  get(name: string): T | undefined {
    return this.#rows.get(name);
  }

  has(name: string): boolean {
    return this.#rows.has(name);
  }

  /** All rows in the order of their keys. */
  all(): T[] {
    return [...this.#rows.values()].sort((a, b) => (this.#key(a) < this.#key(b) ? -1 : 1));
  }

  find(wanted: (row: T) => boolean): T | undefined {
    for (const row of this.#rows.values()) if (wanted(row)) return row;
    return undefined;
  }

  async put(row: T): Promise<void> {
    const key = this.#key(row);
    await this.#storage.put(key, JSON.stringify(row));
    this.#rows.set(key, row);
  }

  async delete(name: string): Promise<void> {
    if (!this.#rows.has(name)) return;
    await this.#storage.delete(name);
    this.#rows.delete(name);
  }
}
