import { checkKey, type ListOptions, type PhysicalStorage, type StorageOp } from "./physical.ts";

interface Folder {
  folders: Map<string, Folder>;
  values: Map<string, Uint8Array>;
}

const newFolder = (): Folder => ({ folders: new Map(), values: new Map() });

/** Keeps everything in memory. Meant for development and tests. */
export class MemoryStorage implements PhysicalStorage {
  readonly type = "inmem";
  readonly #root = newFolder();

  #walk(parts: readonly string[], create: boolean): Folder | undefined {
    let folder = this.#root;
    for (const part of parts) {
      let next = folder.folders.get(part);
      if (!next) {
        if (!create) return undefined;
        next = newFolder();
        folder.folders.set(part, next);
      }
      folder = next;
    }
    return folder;
  }

  async get(key: string): Promise<Uint8Array | undefined> {
    const parts = key.split("/");
    const name = parts.pop()!;
    return this.#walk(parts, false)?.values.get(name);
  }

  async list(prefix: string, options?: ListOptions): Promise<string[]> {
    const folder = this.#walk(prefix === "" ? [] : prefix.replace(/\/$/, "").split("/"), false);
    if (!folder) return [];
    const names = [...folder.values.keys(), ...[...folder.folders.keys()].map((n) => `${n}/`)];
    return storagePage(names, options);
  }

  async commit(ops: readonly StorageOp[]): Promise<void> {
    for (const op of ops) checkKey(op.key);
    for (const op of ops) {
      const parts = op.key.split("/");
      const name = parts.pop()!;
      if (op.value) this.#walk(parts, true)!.values.set(name, op.value);
      else this.#remove(parts, name);
    }
  }

  #remove(parts: string[], name: string): void {
    const trail: Folder[] = [this.#root];
    for (const part of parts) {
      const next = trail[trail.length - 1]!.folders.get(part);
      if (!next) return;
      trail.push(next);
    }
    trail[trail.length - 1]!.values.delete(name);
    // Drop folders that became empty, or lists would show them for ever.
    for (let i = parts.length; i > 0; i--) {
      const folder = trail[i]!;
      if (folder.values.size > 0 || folder.folders.size > 0) return;
      trail[i - 1]!.folders.delete(parts[i - 1]!);
    }
  }

  async close(): Promise<void> {}
}

/** UTF-8 sorts by code point. JavaScript's string comparison sorts by UTF-16 code unit. */
function compareNames(a: string, b: string): number {
  for (let i = 0; i < a.length && i < b.length; i++) {
    const left = a.codePointAt(i)!;
    const right = b.codePointAt(i)!;
    if (left !== right) return left - right;
    if (left > 0xffff) i++;
  }
  return a.length - b.length;
}

const supplementary = /[\u{10000}-\u{10ffff}]/u;

/** In-memory and pending writes must use the same order and cursor as SQLite. */
export function storagePage(names: string[], options?: ListOptions): string[] {
  const after = options?.after;
  // Without surrogate pairs the built-in sort already has the right order.
  if (!supplementary.test(after ?? "") && !names.some((name) => supplementary.test(name))) {
    return pageNames(names.sort(), options);
  }
  const result = (after ? names.filter((name) => compareNames(name, after) > 0) : names).sort(compareNames);
  return options?.limit && options.limit > 0 ? result.slice(0, options.limit) : result;
}

export function pageNames(names: string[], options?: ListOptions): string[] {
  let result = names;
  if (options?.after) result = result.filter((name) => name > options.after!);
  if (options?.limit !== undefined && options.limit > 0) result = result.slice(0, options.limit);
  return result;
}
