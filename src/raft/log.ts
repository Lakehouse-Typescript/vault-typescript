import { closeSync, constants, fdatasync, fsyncSync, ftruncateSync, mkdirSync, openSync, readFileSync, readSync, readdirSync, renameSync, rmSync, write, writeSync } from "node:fs";
import { join } from "node:path";
import { promisify } from "node:util";
import { crc32 } from "node:zlib";

const writeAsync = promisify(write);
const syncAsync = promisify(fdatasync);

/** What an entry of the log asks every server to do. */
export const ENTRY = { empty: 0, change: 1, members: 2, restore: 3 } as const;
export type EntryType = (typeof ENTRY)[keyof typeof ENTRY];

export interface Entry {
  readonly index: number;
  readonly term: number;
  readonly type: EntryType;
  readonly data: Buffer;
}

/** Size of the rest, checksum of the rest, index, term, type. */
const ENTRY_HEADER = 21;
const MAGIC = Buffer.from("VTSLOG01");
/** Magic, index and term of the entry in front of the segment, checksum. */
const SEGMENT_HEADER = 24;
const SEGMENT_SIZE = 64 * 1024 * 1024;
const CACHE_SIZE = 32 * 1024 * 1024;
/** Added to the type of the first entry of every trip to the disk: all entries before it were durable already. */
const AFTER_SYNC = 0x80;

export function encodeEntry(entry: Entry): Buffer {
  const out = Buffer.allocUnsafe(ENTRY_HEADER + entry.data.length);
  out.writeUInt32BE(ENTRY_HEADER - 8 + entry.data.length, 0);
  out.writeUIntBE(entry.index, 8, 6);
  out.writeUIntBE(entry.term, 14, 6);
  out[20] = entry.type;
  entry.data.copy(out, ENTRY_HEADER);
  out.writeUInt32BE(crc32(out.subarray(8)), 4);
  return out;
}

/** Reads the entry at an offset. Undefined when it is cut off or damaged. */
export function decodeEntry(data: Buffer, offset: number): { entry: Entry; end: number } | undefined {
  if (data.length < offset + ENTRY_HEADER) return undefined;
  const end = offset + 8 + data.readUInt32BE(offset);
  if (end < offset + ENTRY_HEADER || end > data.length) return undefined;
  if (crc32(data.subarray(offset + 8, end)) !== data.readUInt32BE(offset + 4)) return undefined;
  return {
    entry: { index: data.readUIntBE(offset + 8, 6), term: data.readUIntBE(offset + 14, 6), type: (data[offset + 20]! & 0x7f) as EntryType, data: data.subarray(offset + ENTRY_HEADER, end) },
    end,
  };
}

export function decodeEntries(data: Buffer): Entry[] {
  const out: Entry[] = [];
  for (let at = 0; at < data.length;) {
    const found = decodeEntry(data, at);
    if (!found) throw new Error("log entries were damaged on their way");
    out.push(found.entry);
    at = found.end;
  }
  return out;
}

export function syncDirectory(directory: string): void {
  const fd = openSync(directory, constants.O_RDONLY);
  try {
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
}

interface Segment {
  readonly file: string;
  readonly fd: number;
  /** Index and term of the entry right before this segment. */
  readonly prevIndex: number;
  readonly prevTerm: number;
  /** Bytes in use, with those that still wait to be written. */
  size: number;
}

interface Place {
  readonly term: number;
  readonly segment: Segment;
  readonly offset: number;
  readonly size: number;
}

interface Waiting {
  readonly segment: Segment;
  readonly offset: number;
  readonly bytes: Buffer;
  readonly index: number;
}

/** The disk refused something and the state of the file is unknown, so this log can't go on. */
export class LogFailure extends Error {
  override readonly name = "LogFailure";
}

/**
 * Append-only log in segment files. Entries become visible at once and durable with `flush`; everything that
 * arrives while the disk is busy shares the next trip to it.
 */
export class RaftLog {
  readonly #directory: string;
  readonly #segments: Segment[] = [];
  /** One place per entry, starting at `firstIndex`. */
  #places: Place[] = [];
  #first = 1;
  #prevTerm = 0;
  #durable = 0;
  #waiting: Waiting[] = [];
  #work: Promise<void> | undefined;
  #failure: LogFailure | undefined;
  readonly #cache = new Map<number, Entry>();
  #cached = 0;
  #busySince = 0;

  constructor(directory: string) {
    this.#directory = directory;
    mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.#open();
  }

  #open(): void {
    for (const name of readdirSync(this.#directory)) if (name.endsWith(".tmp")) rmSync(join(this.#directory, name));
    const files = readdirSync(this.#directory).filter((name) => name.endsWith(".log")).sort();
    files.forEach((name, position) => {
      const file = join(this.#directory, name);
      const data = readFileSync(file);
      const last = position === files.length - 1;
      if (data.length < SEGMENT_HEADER || !data.subarray(0, 8).equals(MAGIC) || crc32(data.subarray(0, 20)) !== data.readUInt32BE(20)) throw new Error(`log segment ${file} is damaged`);
      const segment: Segment = { file, fd: openSync(file, "r+"), prevIndex: data.readUIntBE(8, 6), prevTerm: data.readUIntBE(14, 6), size: SEGMENT_HEADER };
      if (position === 0) {
        this.#first = segment.prevIndex + 1;
        this.#prevTerm = segment.prevTerm;
      } else if (segment.prevIndex !== this.lastIndex) throw new Error(`log segment ${file} does not follow the one before`);
      this.#segments.push(segment);
      for (let at = SEGMENT_HEADER; at < data.length;) {
        const found = decodeEntry(data, at);
        if (!found || found.entry.index !== this.lastIndex + 1) {
          // Only the last write may be incomplete, because that is what a crash can interrupt.
          if (!last || wasSynced(data, at, this.lastIndex)) throw new Error(`log segment ${file} is damaged at byte ${at}`);
          ftruncateSync(segment.fd, at);
          fsyncSync(segment.fd);
          break;
        }
        this.#places.push({ term: found.entry.term, segment, offset: at, size: found.end - at });
        segment.size = at = found.end;
      }
    });
    if (this.#segments.length === 0) this.#addSegment(0, 0);
    this.#durable = this.lastIndex;
  }

  #addSegment(prevIndex: number, prevTerm: number): Segment {
    const file = join(this.#directory, `${String(prevIndex + 1).padStart(16, "0")}.log`);
    const header = Buffer.alloc(SEGMENT_HEADER);
    MAGIC.copy(header);
    header.writeUIntBE(prevIndex, 8, 6);
    header.writeUIntBE(prevTerm, 14, 6);
    header.writeUInt32BE(crc32(header.subarray(0, 20)), 20);
    const draft = openSync(`${file}.tmp`, "w+", 0o600);
    try {
      writeSync(draft, header);
      fsyncSync(draft);
      renameSync(`${file}.tmp`, file);
      syncDirectory(this.#directory);
    } catch (error) {
      closeSync(draft);
      rmSync(`${file}.tmp`, { force: true });
      throw error;
    }
    const segment: Segment = { file, fd: draft, prevIndex, prevTerm, size: SEGMENT_HEADER };
    this.#segments.push(segment);
    return segment;
  }

  /** First entry that is still there. */
  get firstIndex(): number {
    return this.#first;
  }

  get lastIndex(): number {
    return this.#first + this.#places.length - 1;
  }

  get lastTerm(): number {
    return this.#places.at(-1)?.term ?? this.#prevTerm;
  }

  get durableIndex(): number {
    return this.#durable;
  }

  get size(): number {
    return this.#segments.reduce((sum, segment) => sum + segment.size, 0);
  }

  get failure(): LogFailure | undefined {
    return this.#failure;
  }

  /** Milliseconds the disk has been busy with the current write. */
  get stalledFor(): number {
    return this.#busySince === 0 ? 0 : performance.now() - this.#busySince;
  }

  /** Term of an entry. Also knows the entry right before the first one. */
  term(index: number): number | undefined {
    if (index === this.#first - 1) return this.#prevTerm;
    return this.#places[index - this.#first]?.term;
  }

  append(entries: readonly Entry[]): void {
    if (this.#failure) throw this.#failure;
    for (const entry of entries) {
      if (entry.index !== this.lastIndex + 1) throw new Error(`entry ${entry.index} does not follow ${this.lastIndex}`);
      const bytes = encodeEntry(entry);
      let segment = this.#segments.at(-1)!;
      if (segment.size > SEGMENT_HEADER && segment.size + bytes.length > SEGMENT_SIZE) segment = this.#addSegment(this.lastIndex, this.lastTerm);
      this.#places.push({ term: entry.term, segment, offset: segment.size, size: bytes.length });
      this.#waiting.push({ segment, offset: segment.size, bytes, index: entry.index });
      segment.size += bytes.length;
      this.#remember(entry);
    }
  }

  #remember(entry: Entry): void {
    this.#cache.set(entry.index, entry);
    this.#cached += entry.data.length + 100;
    for (const [index, old] of this.#cache) {
      if (this.#cached <= CACHE_SIZE) break;
      this.#forget(index, old);
    }
  }

  #forget(index: number, entry: Entry): void {
    if (this.#cache.delete(index)) this.#cached -= entry.data.length + 100;
  }

  /** Resolves once everything appended so far is on the disk. */
  async flush(): Promise<void> {
    if (this.#failure) throw this.#failure;
    const goal = this.lastIndex;
    while (this.#durable < goal) {
      this.#work ??= this.#write().finally(() => { this.#work = undefined; });
      await this.#work;
    }
  }

  async #write(): Promise<void> {
    const batch = this.#waiting;
    this.#waiting = [];
    if (batch.length === 0) return;
    const head = batch[0]!.bytes;
    head[20]! |= AFTER_SYNC;
    head.writeUInt32BE(crc32(head.subarray(8)), 4);
    this.#busySince = performance.now();
    try {
      for (let i = 0; i < batch.length;) {
        const { segment, offset } = batch[i]!;
        const parts: Buffer[] = [];
        while (i < batch.length && batch[i]!.segment === segment) parts.push(batch[i++]!.bytes);
        const bytes = parts.length === 1 ? parts[0]! : Buffer.concat(parts);
        for (let done = 0; done < bytes.length;) done += (await writeAsync(segment.fd, bytes, done, bytes.length - done, offset + done)).bytesWritten;
      }
    } catch (error) {
      // Nothing of the batch counts, so the file goes back to its last good end.
      this.#undo(error);
      throw error;
    } finally {
      this.#busySince = 0;
    }
    this.#busySince = performance.now();
    try {
      for (const segment of new Set(batch.map((item) => item.segment))) await syncAsync(segment.fd);
    } catch (error) {
      // After a failed sync nobody knows which pages reached the disk.
      throw this.#fail(error);
    } finally {
      this.#busySince = 0;
    }
    this.#durable = Math.max(this.#durable, batch.at(-1)!.index);
  }

  #undo(cause: unknown): void {
    this.#waiting = [];
    try {
      this.#cut(this.#durable);
    } catch {
      this.#fail(cause);
    }
  }

  #fail(cause: unknown): LogFailure {
    return (this.#failure = new LogFailure(`the log can't be written: ${cause instanceof Error ? cause.message : String(cause)}`, { cause }));
  }

  /** Removes the entries behind an index from memory and disk. */
  #cut(index: number): void {
    const place = this.#places[index - this.#first + 1];
    if (!place) return;
    for (let i = index + 1; i <= this.lastIndex; i++) {
      const entry = this.#cache.get(i);
      if (entry) this.#forget(i, entry);
    }
    this.#places.length = index - this.#first + 1;
    while (this.#segments.at(-1) !== place.segment) this.#dropSegment(this.#segments.pop()!);
    place.segment.size = place.offset;
    ftruncateSync(place.segment.fd, place.offset);
    fsyncSync(place.segment.fd);
    this.#durable = Math.min(this.#durable, index);
  }

  #dropSegment(segment: Segment): void {
    closeSync(segment.fd);
    rmSync(segment.file, { force: true });
  }

  /** Removes everything behind an index, because the leader has something else there. */
  async truncateAfter(index: number): Promise<void> {
    if (this.#failure) throw this.#failure;
    await this.#work?.catch(() => undefined);
    this.#waiting = this.#waiting.filter((item) => item.index <= index);
    this.#cut(index);
  }

  /** Forgets the whole log and continues behind an index, after the state came from somewhere else. */
  async reset(index: number, term: number): Promise<void> {
    if (this.#failure) throw this.#failure;
    await this.#work?.catch(() => undefined);
    this.#waiting = [];
    // Newest first, so that a crash in between leaves a log without a gap.
    while (this.#segments.length > 0) this.#dropSegment(this.#segments.pop()!);
    this.#places = [];
    this.#cache.clear();
    this.#cached = 0;
    this.#first = index + 1;
    this.#prevTerm = term;
    this.#durable = index;
    this.#addSegment(index, term);
  }

  /** Removes whole segments with nothing newer than an index. */
  compact(index: number): void {
    while (this.#segments.length > 1 && this.#segments[1]!.prevIndex <= Math.min(index, this.#durable)) {
      const next = this.#segments[1]!;
      const count = next.prevIndex + 1 - this.#first;
      for (let i = this.#first; i <= next.prevIndex; i++) {
        const entry = this.#cache.get(i);
        if (entry) this.#forget(i, entry);
      }
      this.#places.splice(0, count);
      this.#first = next.prevIndex + 1;
      this.#prevTerm = next.prevTerm;
      this.#dropSegment(this.#segments.shift()!);
    }
  }

  /** Starts a new segment, so that the current one can be removed later. */
  roll(): void {
    const segment = this.#segments.at(-1)!;
    if (segment.size > SEGMENT_HEADER && !this.#failure) this.#addSegment(this.lastIndex, this.lastTerm);
  }

  /** Entries from an index on, until about `maxBytes` are together. */
  read(from: number, maxBytes = 1_048_576, to = this.lastIndex): Entry[] {
    const out: Entry[] = [];
    let bytes = 0;
    for (let index = Math.max(from, this.#first); index <= to && (bytes < maxBytes || out.length === 0); index++) {
      const place = this.#places[index - this.#first];
      if (!place) break;
      let entry = this.#cache.get(index);
      if (!entry) {
        const buffer = Buffer.allocUnsafe(place.size);
        readSync(place.segment.fd, buffer, 0, place.size, place.offset);
        entry = decodeEntry(buffer, 0)?.entry;
        if (!entry) throw this.#fail(new Error(`entry ${index} is damaged on the disk`));
      }
      out.push(entry);
      bytes += place.size;
    }
    return out;
  }

  async close(): Promise<void> {
    await this.flush().catch(() => undefined);
    for (const segment of this.#segments.splice(0)) closeSync(segment.fd);
    this.#failure ??= new LogFailure("the log is closed");
  }
}

/** Whether a later write follows the damaged place. It only started after this place was safe on the disk. */
function wasSynced(data: Buffer, from: number, lastIndex: number): boolean {
  for (let at = from + 1; at + ENTRY_HEADER <= data.length; at++) {
    const index = data.readUIntBE(at + 8, 6);
    if (index > lastIndex && index < lastIndex + 1_000_000 && data[at + 20]! >= AFTER_SYNC && decodeEntry(data, at)) return true;
  }
  return false;
}
