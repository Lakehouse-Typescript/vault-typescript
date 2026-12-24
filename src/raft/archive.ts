import { createHash } from "node:crypto";
import { once } from "node:events";
import { createGunzip, createGzip } from "node:zlib";
import type { SnapshotMeta } from "./node.ts";
import { quote } from "../util/quote.ts";

const BLOCK = 512;

function tarHeader(name: string, size: number, time: number): Buffer {
  const header = Buffer.alloc(BLOCK);
  header.write(name, 0, 100);
  const octal = (value: number, offset: number, length: number): void => {
    header.write(value.toString(8).padStart(length - 1, "0"), offset, length - 1, "latin1");
  };
  octal(0o600, 100, 8);
  octal(0, 108, 8);
  octal(0, 116, 8);
  if (size < 8 ** 11) octal(size, 124, 12);
  else {
    // Sizes from 8 GiB on don't fit in octal digits.
    header[124] = 0x80;
    header.writeBigUInt64BE(BigInt(size), 128);
  }
  octal(time, 136, 12);
  header.fill(32, 148, 156);
  header[156] = 48;
  header.write("ustar\x0000", 257, 8, "latin1");
  let sum = 0;
  for (const byte of header) sum += byte;
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "latin1");
  return header;
}

const padding = (size: number): Buffer => Buffer.alloc((BLOCK - (size % BLOCK)) % BLOCK);

export interface ArchiveSource {
  readonly meta: SnapshotMeta;
  /** Exact size of `content`. */
  readonly size: number;
  readonly content: AsyncIterable<Uint8Array>;
  /** Protects the checksums, so that a restore notices a snapshot of another cluster. */
  readonly seal: (sums: Buffer) => Promise<Buffer>;
}

async function* tar(source: ArchiveSource): AsyncGenerator<Uint8Array> {
  const { meta } = source;
  const time = Math.floor(Date.now() / 1000);
  const about = Buffer.from(JSON.stringify({
    Version: 1, ID: "bolt-snapshot", Index: meta.index, Term: meta.term, Peers: null,
    Configuration: { Servers: meta.members.map((m) => ({ Suffrage: m.voter ? 0 : 1, ID: m.id, Address: m.address })) }, ConfigurationIndex: meta.membersIndex, Size: source.size,
  }));
  yield Buffer.concat([tarHeader("meta.json", about.length, time), about, padding(about.length), tarHeader("state.bin", source.size, time)]);
  const hash = createHash("sha256");
  let size = 0;
  for await (const chunk of source.content) {
    hash.update(chunk);
    size += chunk.length;
    yield chunk;
  }
  if (size !== source.size) throw new Error(`the snapshot has ${size} bytes instead of ${source.size}`);
  const sums = Buffer.from(`${createHash("sha256").update(about).digest("hex")}  meta.json\n${hash.digest("hex")}  state.bin\n`);
  const sealed = await source.seal(sums);
  yield Buffer.concat([padding(size), tarHeader("SHA256SUMS", sums.length, time), sums, padding(sums.length), tarHeader("SHA256SUMS.sealed", sealed.length, time), sealed, padding(sealed.length), Buffer.alloc(2 * BLOCK)]);
}

/** Writes a snapshot in the layout that `vault operator raft snapshot inspect` understands. */
export async function* writeArchive(source: ArchiveSource): AsyncGenerator<Uint8Array> {
  const gzip = createGzip({ level: 6 });
  const feed = (async () => {
    try {
      for await (const chunk of tar(source)) {
        // The reader may be gone, and then nothing would wake us up again.
        if (gzip.destroyed) return;
        if (!gzip.write(chunk)) await Promise.race([once(gzip, "drain"), once(gzip, "close")]);
      }
      gzip.end();
    } catch (error) {
      gzip.destroy(error instanceof Error ? error : new Error(String(error)));
    }
  })();
  yield* gzip as AsyncIterable<Uint8Array>;
  await feed;
}

export interface ArchiveSink {
  /** Takes the content. */
  write(chunk: Uint8Array): Promise<void>;
}

export interface ArchiveFacts {
  readonly meta: Record<string, unknown>;
  readonly sums: Buffer;
  readonly sealed: Buffer;
}

/** Reads a snapshot, passes its content on and checks it against the checksums inside. */
export async function readArchive(input: AsyncIterable<Uint8Array>, sink: ArchiveSink): Promise<ArchiveFacts> {
  const gunzip = createGunzip();
  let failure: Error | undefined;
  const feed = (async () => {
    let any = false;
    try {
      for await (const chunk of input) {
        any = true;
        if (gunzip.destroyed) return;
        if (!gunzip.write(chunk)) await Promise.race([once(gunzip, "drain"), once(gunzip, "close")]);
      }
      if (!any) throw new Error("EOF");
      gunzip.end();
    } catch (error) {
      failure = error instanceof Error ? error : new Error(String(error));
      gunzip.destroy(failure);
    }
  })();
  const parts = (gunzip as AsyncIterable<Buffer>)[Symbol.asyncIterator]();
  let rest: Buffer = Buffer.alloc(0);
  const next = async (): Promise<boolean> => {
    let part: IteratorResult<Buffer>;
    try {
      part = await parts.next();
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "Z_DATA_ERROR" && !facts.started) throw new Error("failed to decompress snapshot: gzip: invalid header", { cause: error });
      if (code === "Z_BUF_ERROR") throw new Error("failed to read snapshot file: failed reading snapshot: unexpected EOF", { cause: error });
      throw new Error(`failed to ${failure?.message === "EOF" ? "decompress snapshot" : "read snapshot file"}: ${(error as Error).message}`, { cause: error });
    }
    if (part.done) return false;
    facts.started = true;
    rest = rest.length === 0 ? part.value : Buffer.concat([rest, part.value]);
    return true;
  };
  const facts = { started: false };
  const take = async (size: number): Promise<Buffer> => {
    while (rest.length < size) if (!(await next())) throw new Error("failed to read snapshot file: failed reading snapshot: unexpected EOF");
    const out = rest.subarray(0, size);
    rest = rest.subarray(size);
    return out;
  };
  const files = new Map<string, Buffer>();
  const hashes = new Map<string, string>();
  try {
    for (;;) {
      const header = await take(BLOCK);
      if (header.every((byte) => byte === 0)) break;
      const text = (from: number, to: number): string => header.toString("latin1", from, to).replace(/\0[^]*$/, "").trim();
      const name = text(0, 100);
      const size = header[124]! & 0x80 ? Number(header.readBigUInt64BE(128)) : Number.parseInt(text(124, 136) || "0", 8);
      if (!Number.isSafeInteger(size) || size < 0) throw new Error("failed to read snapshot file: the archive is damaged");
      const type = String.fromCharCode(header[156]!);
      const hash = createHash("sha256");
      if (type !== "0" && type !== "\0") {
        // Extra records of other tools say nothing about the snapshot.
        for (let left = size; left > 0; left -= (await take(Math.min(left, 65_536))).length);
      } else if (name === "state.bin") {
        for (let left = size; left > 0;) {
          if (rest.length === 0 && !(await next())) throw new Error("failed to read snapshot file: failed reading snapshot: unexpected EOF");
          const chunk = rest.subarray(0, left);
          rest = rest.subarray(chunk.length);
          left -= chunk.length;
          hash.update(chunk);
          await sink.write(chunk);
        }
        hashes.set(name, hash.digest("hex"));
      } else {
        if (size > 1_048_576) throw new Error(`failed to read snapshot file: ${name} is too big`);
        const content = Buffer.from(await take(size));
        files.set(name, content);
        hashes.set(name, hash.update(content).digest("hex"));
      }
      await take(padding(size).length);
    }
  } finally {
    gunzip.destroy();
    await feed;
  }
  const sums = files.get("SHA256SUMS");
  const about = files.get("meta.json");
  if (!sums || !about || !hashes.has("state.bin")) throw new Error("failed to read snapshot file: files are missing in the archive");
  const listed = new Map(sums.toString().split("\n").filter(Boolean).map((line) => [line.slice(66), line.slice(0, 64)]));
  for (const name of ["meta.json", "state.bin"]) if (listed.get(name) !== hashes.get(name)) throw new Error(`failed to read snapshot file: failed checking integrity of snapshot: hash check failed for ${quote(name)}`);
  return { meta: JSON.parse(about.toString()) as Record<string, unknown>, sums, sealed: files.get("SHA256SUMS.sealed") ?? Buffer.alloc(0) };
}
